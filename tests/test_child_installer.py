"""Automated tests for the dedicated child-PC installer program and batch launcher."""
import ast
import datetime as dt
import json
from pathlib import Path
import shutil
import site
import socket
import ssl
import subprocess
import sys
import time
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest
import trustme

import install_child_agent as installer
from agent.transport import spki_pin
from conftest import API, ROOT, child, create_code, expect, mutation, parent
from test_windows_agent import tls_server


def test_installer_uses_only_stdlib_imports():
    source = (ROOT / "install_child_agent.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= sys.stdlib_module_names | {"tkinter"}


def test_spki_pin_matches_agent_transport_for_rsa_ecdsa_and_v1(tmp_path):
    ca = trustme.CA()
    rsa_cert = ca.issue_cert("ogk-lab.local")
    pem_path = tmp_path / "lab-cert.pem"
    rsa_cert.cert_chain_pems[0].write_to_path(pem_path)
    expected_rsa = spki_pin(ssl.PEM_cert_to_DER_cert(pem_path.read_text(encoding="utf-8")))
    assert installer.spki_pin_from_cert_file(pem_path) == expected_rsa

    # Full chain PEM (leaf + CA) must still pin the first (leaf) certificate.
    chain_bytes = rsa_cert.cert_chain_pems[0].bytes() + b"\n" + ca.cert_pem.bytes()
    assert installer.spki_pin_from_cert_bytes(chain_bytes) == expected_rsa

    # ECDSA P-256 certificate in raw DER format.
    ec_key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ecdsa.ogk-lab.local")])
    now = dt.datetime.now(dt.timezone.utc)
    ec_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ec_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(ec_key, hashes.SHA256())
    )
    ec_der = ec_cert.public_bytes(serialization.Encoding.DER)
    assert installer.spki_pin_from_cert_bytes(ec_der) == spki_pin(ec_der)

    # X.509 v1 certificate (no [0] EXPLICIT version wrapper in tbsCertificate).
    def der_tlv(tag: int, body: bytes) -> bytes:
        n = len(body)
        if n < 0x80:
            ln = bytes([n])
        else:
            raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
            ln = bytes([0x80 | len(raw)]) + raw
        return bytes([tag]) + ln + body

    spki_der = ec_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    alg_id = der_tlv(0x30, b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02")  # ecdsa-with-SHA256
    name_seq = der_tlv(0x30, b"")
    validity_seq = der_tlv(0x30, b"\x17\x0d260101000000Z\x17\x0d270101000000Z")
    tbs_v1 = der_tlv(0x30, der_tlv(0x02, b"\x01") + alg_id + name_seq + validity_seq + name_seq + spki_der)
    v1_der = der_tlv(0x30, tbs_v1 + alg_id + der_tlv(0x03, b"\x00\x00"))
    assert installer.spki_pin_from_cert_bytes(v1_der) == spki_pin(v1_der)

    for bad in (b"", b"\x30\x80\x00\x00", b"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"):
        with pytest.raises(ValueError):
            installer.spki_pin_from_cert_bytes(bad)


def test_validation_and_powershell_builder(tmp_path):
    assert installer.validate_origin("https://ogk-lab.local:8443/") == "https://ogk-lab.local:8443"
    for bad_origin in ("http://localhost:8443", "https://localhost:8443/path", "https://user@localhost:8443", "https://localhost:0"):
        with pytest.raises(ValueError):
            installer.validate_origin(bad_origin)

    pin1 = "A" * 43 + "="
    pin2 = "B" * 43 + "="
    assert installer.validate_pins([pin1, pin1]) == (pin1,)
    assert installer.validate_pins([pin1, pin2]) == (pin1, pin2)
    with pytest.raises(ValueError):
        installer.validate_pins([])
    with pytest.raises(ValueError):
        installer.validate_pins([pin1, pin2, "C" * 43 + "="])
    with pytest.raises(ValueError):
        installer.validate_pin("not-a-pin")

    fake_py = tmp_path / "python.exe"
    fake_uv = tmp_path / "uv.exe"
    fake_ca = tmp_path / "ca.pem"
    for path in (fake_py, fake_uv, fake_ca):
        path.write_bytes(b"stub")

    cfg = installer.validate_install_config(
        origin="https://ogk-lab.local:8443",
        pins=[pin1, pin2],
        child_account="be.an",
        python_exe=fake_py,
        uv_exe=fake_uv,
        ca_pem=fake_ca,
    )
    script_dry = installer.build_install_ps_script(
        action="Install",
        origin=cfg.origin,
        pins=cfg.pins,
        child_account=cfg.child_account,
        ca_pem=cfg.ca_pem,
        python_exe=cfg.python_exe,
        uv_exe=cfg.uv_exe,
        apply=False,
    )
    assert "-Apply" not in script_dry
    assert f"@('{pin1}', '{pin2}')" in script_dry
    assert "''" not in script_dry

    # Single quotes inside paths/names must be escaped cleanly for PowerShell.
    quoted = installer.quote_ps_literal("O'Connor (3)")
    assert quoted == "'O''Connor (3)'"

    script_apply = installer.build_install_ps_script(action="RemoveService", offline_admin_recovery=True, apply=True)
    assert "-OfflineAdminRecovery" in script_apply and "-Apply" in script_apply


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell dry-run verification")
def test_powershell_dry_run_via_encoded_command():
    dry_script = installer.build_install_ps_script(action="Install", apply=False)
    code, out = installer.run_ps_encoded(dry_script, cwd=ROOT)
    assert code == 0, out
    assert "No changes without -Apply" in out

    dns_dry = installer.build_f2_network_ps_script(action="Restore", apply=False)
    code2, out2 = installer.run_ps_encoded(dns_dry, cwd=ROOT)
    assert code2 == 0, out2
    assert "No changes without -Apply" in out2


def test_check_server_connection_against_real_tls_server(app, tmp_path):
    with tls_server(app, tmp_path) as (origin, pin, ca_path):
        ok = installer.check_server_connection(origin, [pin], ca_path)
        assert ok["ok"] is True and ok["status"] == 200 and ok["actual_pin"] == pin

        wrong = installer.check_server_connection(origin, ["A" * 43 + "="], ca_path)
        assert wrong["ok"] is False and wrong["actual_pin"] == pin

        no_ca = installer.check_server_connection(origin, [pin], None)
        assert no_ca["ok"] is False

        bad_host = installer.check_server_connection(origin.replace("127.0.0.1", "localhost"), [pin], ca_path)
        assert bad_host["ok"] is False


def test_export_child_bundle_excludes_secrets_and_prefills_defaults(tmp_path):
    ca = trustme.CA()
    cert = ca.issue_cert("ogk-lab.local")
    ca_file = tmp_path / "source-ca.pem"
    cert_file = tmp_path / "source-cert.pem"
    ca.cert_pem.write_to_path(ca_file)
    cert.cert_chain_pems[0].write_to_path(cert_file)

    dest = tmp_path / "bundle"
    result = installer.export_child_bundle(
        dest,
        origin="https://ogk-lab.local:8443",
        ca_pem=ca_file,
        cert_pem=cert_file,
        source_root=ROOT,
    )
    assert result["origin"] == "https://ogk-lab.local:8443"
    assert len(result["pins"]) == 1

    # Must include child installer, agent, server/app, scripts, and public trust files.
    for rel in (
        "install_child_agent.py",
        "install_child_agent.bat",
        "agent_bootstrap.py",
        "pyproject.toml",
        "uv.lock",
        "agent/windows_service.py",
        "agent/study_extension/manifest.json",
        "server/__init__.py",
        "server/app/json_input.py",
        "scripts/Install-WindowsAgent.ps1",
        "scripts/Test-WindowsAgentVm.ps1",
        "scripts/Set-F2LabNetwork.ps1",
        "scripts/Install-Prerequisites.ps1",
        "lab-ca.pem",
        "lab-cert.pem",
        "child-setup.json",
    ):
        assert (dest / rel).is_file(), rel

    # Must NEVER include private keys, database, dashboard, or tests.
    for forbidden in ("lab.key", "demo-master.key", "demo.sqlite3", "data", "dashboard", "tests"):
        assert not (dest / forbidden).exists(), forbidden

    loaded = installer.detect_local_defaults(dest)
    assert loaded["origin"] == "https://ogk-lab.local:8443"
    assert loaded["pins"] == result["pins"]
    assert Path(loaded["ca_pem"]) == dest / "lab-ca.pem"

    # When running from source repo root, detect_local_defaults falls back to data/lab-*.pem.
    repo_like = tmp_path / "repo_like"
    (repo_like / "data").mkdir(parents=True)
    shutil.copy2(ca_file, repo_like / "data" / "lab-ca.pem")
    shutil.copy2(cert_file, repo_like / "data" / "lab-cert.pem")
    repo_defaults = installer.detect_local_defaults(repo_like)
    assert Path(repo_defaults["ca_pem"]) == repo_like / "data" / "lab-ca.pem"
    assert Path(repo_defaults["cert_pem"]) == repo_like / "data" / "lab-cert.pem"
    assert repo_defaults["pins"] == result["pins"]

    # Refuse bundling a .key file or overwriting non-empty bundle without overwrite=True.
    bad_key = tmp_path / "secret.key"
    bad_key.write_text("PRIVATE", encoding="utf-8")
    with pytest.raises(ValueError):
        installer.export_child_bundle(tmp_path / "b2", cert_pem=bad_key, source_root=ROOT)
    with pytest.raises(ValueError):
        installer.export_child_bundle(dest, origin="https://ogk-lab.local:8443", source_root=ROOT, overwrite=False)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows .bat launcher smoke test")
def test_batch_launcher_cli_pin_and_bundle(tmp_path):
    ca = trustme.CA()
    cert = ca.issue_cert("ogk-lab.local")
    cert_file = tmp_path / "leaf.pem"
    ca_file = tmp_path / "ca.pem"
    cert.cert_chain_pems[0].write_to_path(cert_file)
    ca.cert_pem.write_to_path(ca_file)
    expected_pin = spki_pin(ssl.PEM_cert_to_DER_cert(cert_file.read_text(encoding="utf-8")))

    assert "install_child_agent.bat" not in installer.BUNDLE_ROOT_FILES

    bat = ROOT / "run_app.bat"
    proc = subprocess.run(
        ["cmd.exe", "/c", str(bat), "--child", "pin", "--cert", str(cert_file)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert expected_pin in proc.stdout

    bundle_dir = tmp_path / "child-pkg"
    proc_exp = subprocess.run(
        [
            "cmd.exe",
            "/c",
            str(bat),
            "--child",
            "export-bundle",
            "--dest",
            str(bundle_dir),
            "--origin",
            "https://ogk-lab.local:8443",
            "--cert",
            str(cert_file),
            "--ca",
            str(ca_file),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert proc_exp.returncode == 0, proc_exp.stdout + proc_exp.stderr
    assert (bundle_dir / "install_child_agent.bat").is_file()
    setup_data = json.loads((bundle_dir / "child-setup.json").read_text(encoding="utf-8"))
    assert setup_data["origin"] == "https://ogk-lab.local:8443"
    assert setup_data["pins"] == [expected_pin]

    # Run the exported .bat from inside the clean bundle (without .venv) to verify fallback Python lookup.
    proc_bundle = subprocess.run(
        ["cmd.exe", "/c", str(bundle_dir / "install_child_agent.bat"), "pin", "--cert", str(bundle_dir / "lab-cert.pem")],
        cwd=str(bundle_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert proc_bundle.returncode == 0, proc_bundle.stdout + proc_bundle.stderr
    assert expected_pin in proc_bundle.stdout
    assert not (bundle_dir / ".venv").exists()


def test_one_click_installer_helpers(monkeypatch, tmp_path):
    # Account names follow Windows local-account rules and passwords never reach the command line.
    assert installer.validate_windows_account_name("  be.an ") == "be.an"
    for bad in ("", "a" * 21, "be/an", "be@an", "tre."):
        with pytest.raises(ValueError):
            installer.validate_windows_account_name(bad)
    seen = {}

    def fake_run(cmd, **kwargs):
        seen.update(cmd=cmd, env=kwargs["env"])
        return subprocess.CompletedProcess(cmd, 0, stdout="Đã tạo tài khoản be.an\n", stderr="")

    monkeypatch.setattr(installer.subprocess, "run", fake_run)
    assert installer.create_child_account("be.an", "S3cret-Pass!") == (0, "Đã tạo tài khoản be.an")
    assert seen["env"]["OGK_CHILD_PASSWORD"] == "S3cret-Pass!"
    assert not any("S3cret-Pass!" in part for part in seen["cmd"])
    import base64
    script = base64.b64decode(seen["cmd"][seen["cmd"].index("-EncodedCommand") + 1]).decode("utf-16-le")
    assert "S-1-5-32-545" in script and "S3cret-Pass!" not in script and "Remove-Item Env:OGK_CHILD_PASSWORD" in script
    with pytest.raises(ValueError):
        installer.create_child_account("be.an", "")
    monkeypatch.undo()

    # The DNS step keeps the PC's own resolver as upstream and refuses ambiguous adapters.
    replies = iter([(0, "OK|Ethernet|192.168.1.1,8.8.8.8"), (0, "MULTI|Wi-Fi, Ethernet"), (0, "OK|Ethernet|")])
    monkeypatch.setattr(installer, "run_ps_encoded", lambda *a, **k: next(replies))
    assert installer.detect_dns_plan() == {"ok": True, "adapter": "Ethernet", "upstream": "192.168.1.1"}
    assert "Wi-Fi, Ethernet" in installer.detect_dns_plan()["message"]
    assert installer.detect_dns_plan()["ok"] is False
    monkeypatch.undo()

    assert installer.parse_prereq_output("Downloading...\nPYTHON=C:\\Program Files\\Python312\\python.exe\n"
                                         "UV=C:\\Program Files\\Python312\\Scripts\\uv.exe") == (
        r"C:\Program Files\Python312\python.exe", r"C:\Program Files\Python312\Scripts\uv.exe")
    cleanup = installer.build_cleanup_ps_script()
    assert "Get-Service" in cleanup and "Service is already registered" in cleanup
    assert "ReparsePoint" in cleanup and "-Action Restore -Apply" in cleanup
    assert installer.build_prereq_ps_script().endswith("Install-Prerequisites.ps1' -Apply")
    assert installer.friendly_error("[LỖI] Something odd") == "Chi tiết: Something odd"

    # Double-click elevates and offers to fetch Python; CLI subcommands never trigger UAC.
    bat = installer.CHILD_LAUNCHER_BAT
    assert bat == (ROOT / "install_child_agent.bat").read_text(encoding="utf-8")
    assert bat.index('if not "%~1"=="" goto :FIND_PY') < bat.index("-Verb RunAs") < bat.index("\n:FIND_PY")
    assert "Install-Prerequisites.ps1\" -Apply" in bat and "OGK_PREREQ_DONE" in bat
    prereq = (ROOT / "scripts" / "Install-Prerequisites.ps1").read_text(encoding="utf-8")
    assert "Get-AuthenticodeSignature" in prereq and "Python Software Foundation" in prereq
    assert "InstallAllUsers=1" in prereq and "Include_tcltk=1" in prereq


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell streaming")
def test_run_ps_streaming_reports_lines_and_errors():
    lines = []
    code, out = installer.run_ps_streaming(
        "Write-Output 'buoc 1'; & cmd.exe /c 'echo tien-trinh 1>&2'; Write-Output 'buoc 2'; throw 'Dependency install failed (2).'",
        lines.append)
    assert code != 0
    assert {"buoc 1", "tien-trinh", "buoc 2", "[LỖI] Dependency install failed (2)."} <= set(lines)
    assert "kiểm tra kết nối Internet" in installer.friendly_error(out)
    code, _ = installer.run_ps_streaming(installer.build_prereq_ps_script(apply=False), lines.append)
    assert code == 0 and any(line.startswith("Plan: Python") for line in lines)


def test_cli_main_subcommands_and_gui_smoke(app, tmp_path, monkeypatch, capsys):
    with tls_server(app, tmp_path) as (origin, pin, ca_path):
        assert installer.main(["check-server", "--origin", origin, "--pin", pin, "--ca", str(ca_path)]) == 0
        assert "Kết nối thành công" in capsys.readouterr().out
        assert installer.main(["check-server", "--origin", origin, "--pin", "A" * 43 + "=", "--ca", str(ca_path)]) == 1
        assert "SPKI pin không khớp" in capsys.readouterr().out

    import tkinter as tk

    monkeypatch.setattr(installer, "find_all_users_pythons", lambda: [])
    monkeypatch.setattr(installer, "list_standard_user_accounts", lambda: ["be.an"])
    monkeypatch.setattr(installer, "list_active_network_adapters", lambda: ["Ethernet"])
    monkeypatch.setattr(installer, "inspect_agent_status", lambda: {
        "install_dir": r"C:\Program Files\OpenGuardKids",
        "install_exists": False,
        "data_dir": r"C:\ProgramData\OpenGuardKids",
        "data_exists": False,
        "data_note": "Chưa tồn tại",
        "service_state": "Chưa cài đặt",
        "service_account": "",
    })

    monkeypatch.setattr(installer, "dns_filter_enabled", lambda: False)
    monkeypatch.setattr(installer, "detect_dns_plan", lambda: {"ok": True, "adapter": "Ethernet", "upstream": "192.0.2.53"})

    def verify_child_gui(self):
        self.update_idletasks()
        assert self.winfo_reqheight() <= 560
        assert self.winfo_reqwidth() <= 680

        def walk(w):
            yield w
            for c in w.winfo_children():
                yield from walk(c)

        widgets = list(walk(self))
        assert not any(type(w).__name__ in {"Notebook", "Canvas"} for w in widgets)
        buttons = {w.cget("text"): w for w in widgets if type(w).__name__ in {"Button", "TButton"} and "text" in w.keys()}
        assert {"Cài đặt", "Kiểm tra kết nối", "Gỡ cài đặt", "Tạo tài khoản...", "Xem nhật ký", "Nâng cao..."} <= set(buttons)
        labels = [w.cget("text") for w in widgets if type(w).__name__ == "Label" and "text" in w.keys()]
        assert "Tài khoản Windows của trẻ:" in labels
        assert any("khác với tên hồ sơ tạo trên Web" in txt for txt in labels)
        # The one-button flow shows every step as a checklist with its current state.
        for _, title in installer.INSTALL_STEPS:
            assert title in labels
        assert "be.an" in labels  # the detected Standard User is already ticked
        assert "Sẽ bật sau khi cài dịch vụ" in labels
        checks = [w for w in widgets if type(w).__name__ in {"Checkbutton", "TCheckbutton"}]
        assert any("Bật lọc web" in str(w.cget("text")) for w in checks)
        assert str(buttons["Gỡ cài đặt"].cget("state")) == "disabled"
        buttons["Xem nhật ký"].invoke()
        self.update_idletasks()
        buttons["Nâng cao..."].invoke()
        self.update_idletasks()
        self.destroy()

    monkeypatch.setattr(tk.Tk, "mainloop", verify_child_gui)
    import gc
    try:
        assert installer.main(["--gui"]) == 0
    except tk.TclError as exc:
        if "no display" in str(exc).lower():
            pytest.skip(f"Tk display unavailable: {exc}")
        raise
    finally:
        gc.collect()


def test_two_machines_export_pair_and_sync_without_host_changes(app, client, tmp_path):
    """Simulate 1 server + 2 separate child machines running solely from exported bundles in tmp_path."""
    app.state.clock = time.time
    parent(client)
    kid = child(client, "Bé An")
    code1 = create_code(client, kid["id"])
    code2 = create_code(client, kid["id"])

    server_dir = tmp_path / "server_machine"
    server_dir.mkdir()
    site_dir = next(p for p in site.getsitepackages() if Path(p).name == "site-packages")

    child_worker = tmp_path / "run_isolated_child.py"
    child_worker.write_text(
        """
import json, site, sys
from pathlib import Path
from threading import Event

bundle = Path(sys.argv[1]).resolve()
data_dir = Path(sys.argv[2]).resolve()
code = sys.argv[3]
site_pkg = sys.argv[4]

site.addsitedir(site_pkg)
sys.path = [str(bundle), *[p for p in sys.path if Path(p).resolve() != bundle]]

import install_child_agent as inst
import agent.runtime as rt
from agent.runtime import Agent, TrayBridge
from agent.storage import DPAPI, Store
from agent.transport import Transport

# Verify code is imported strictly from the exported child bundle, not repo root.
assert Path(inst.__file__).resolve().is_relative_to(bundle)
assert Path(rt.__file__).resolve().is_relative_to(bundle)

defaults = inst.detect_local_defaults(bundle)
chk = inst.check_server_connection(defaults["origin"], defaults["pins"], Path(defaults["ca_pem"]))
assert chk["ok"] and chk["status"] == 200, chk

class MemProtector:
    def protect(self, raw): return raw
    def unprotect(self, raw): return raw

protector = DPAPI() if sys.platform == "win32" else MemProtector()
store = Store(data_dir, protector)
bridge = TrayBridge()
bridge.attach(1)
bridge.receive(1, {"op": "pulse"})
transport = Transport(defaults["origin"], defaults["pins"], Path(defaults["ca_pem"]))
agent = Agent(store, transport, bridge, Event())
agent.enroll(code)
bridge.receive(1, {"op": "pulse"})
agent._controls(heartbeat=True)
assert agent.policy["version"] == 1
print(json.dumps({
    "device_id": agent.credentials["device_id"],
    "child_id": agent.credentials["child_id"],
    "policy_version": agent.policy["version"],
}))
""".strip(),
        encoding="utf-8",
    )

    with tls_server(app, server_dir) as (origin, pin, ca_path):
        leaf_path = server_dir / "leaf.pem"
        bundle1 = tmp_path / "child_machine_1"
        bundle2 = tmp_path / "child_machine_2"
        for dest in (bundle1, bundle2):
            installer.export_child_bundle(dest, origin=origin, ca_pem=ca_path, cert_pem=leaf_path, source_root=ROOT)

        results = []
        for idx, (bundle, code) in enumerate(((bundle1, code1), (bundle2, code2)), start=1):
            data_dir = tmp_path / f"child_data_{idx}"
            data_dir.mkdir()
            proc = subprocess.run(
                [sys.executable, "-I", "-S", str(child_worker), str(bundle), str(data_dir), code, site_dir],
                cwd=str(bundle),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
            results.append(json.loads(proc.stdout.strip().splitlines()[-1]))

        dev1, dev2 = results[0]["device_id"], results[1]["device_id"]
        assert dev1 != dev2
        assert results[0]["child_id"] == results[1]["child_id"] == kid["id"]

        # Reusing an already consumed pairing code on another installation must fail.
        bundle3 = tmp_path / "child_machine_reuse"
        installer.export_child_bundle(bundle3, origin=origin, ca_pem=ca_path, cert_pem=leaf_path, source_root=ROOT)
        data3 = tmp_path / "child_data_3"
        data3.mkdir()
        reuse = subprocess.run(
            [sys.executable, "-I", "-S", str(child_worker), str(bundle3), str(data3), code1, site_dir],
            cwd=str(bundle3),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert reuse.returncode != 0

        # Parent server sees both paired child devices under the child profile.
        listed = expect(client.get(f"{API}/devices?child_id={kid['id']}"), 200)["items"]
        assert {item["id"] for item in listed} == {dev1, dev2}
        assert all(item["status"] == "active" for item in listed)

        # Grant +15 min on device 1 and verify shared child quota & device 2 receives it.
        cmd_body = {"operation_id": str(uuid4()), "device_id": dev1, "kind": "add_15_minutes"}
        expect(mutation(client, "POST", "/commands", cmd_body), 201)

        # Run a second isolated check on device 1 & device 2 to verify command delivery and shared quota.
        verify_script = tmp_path / "verify_sync.py"
        verify_script.write_text(
            """
import json, site, sys
from pathlib import Path
from threading import Event

bundle = Path(sys.argv[1]).resolve()
data_dir = Path(sys.argv[2]).resolve()
site_pkg = sys.argv[3]
site.addsitedir(site_pkg)
sys.path = [str(bundle), *[p for p in sys.path if Path(p).resolve() != bundle]]

import install_child_agent as inst
from agent.runtime import Agent, TrayBridge
from agent.storage import DPAPI, Store
from agent.transport import Transport

defaults = inst.detect_local_defaults(bundle)
class MemProtector:
    def protect(self, raw): return raw
    def unprotect(self, raw): return raw
protector = DPAPI() if sys.platform == "win32" else MemProtector()
store = Store(data_dir, protector)
bridge = TrayBridge()
bridge.attach(1)
bridge.receive(1, {"op": "pulse"})
transport = Transport(defaults["origin"], defaults["pins"], Path(defaults["ca_pem"]))
agent = Agent(store, transport, bridge, Event())
agent._controls(heartbeat=True)
agent._send_pending()
transparency = agent._api("GET", f"/children/{agent.credentials['child_id']}/transparency")
print(json.dumps({"bonus_seconds_today": transparency["bonus_seconds_today"], "last_credit": agent.last_credit}))
""".strip(),
            encoding="utf-8",
        )
        p1 = subprocess.run(
            [sys.executable, "-I", "-S", str(verify_script), str(bundle1), str(tmp_path / "child_data_1"), site_dir],
            cwd=str(bundle1), capture_output=True, text=True, timeout=30,
        )
        assert p1.returncode == 0, p1.stdout + "\n" + p1.stderr
        assert json.loads(p1.stdout.strip().splitlines()[-1]) == {"bonus_seconds_today": 900, "last_credit": 900}

        p2 = subprocess.run(
            [sys.executable, "-I", "-S", str(verify_script), str(bundle2), str(tmp_path / "child_data_2"), site_dir],
            cwd=str(bundle2), capture_output=True, text=True, timeout=30,
        )
        assert p2.returncode == 0, p2.stdout + "\n" + p2.stderr
        assert json.loads(p2.stdout.strip().splitlines()[-1])["bonus_seconds_today"] == 900

        assert expect(client.get(f"{API}/commands/{cmd_body['operation_id']}"), 200)["status"] == "applied"


def test_lan_server_prep_multi_san_reuse_and_bundle_tls(app, tmp_path):
    import uvicorn
    from threading import Thread
    import run_lan_server as lan
    from server.app.serve import tls_config

    assert lan.build_lan_origin("192.168.1.50", 8443) == "https://192.168.1.50:8443"
    assert lan.build_lan_origin("OGK-Lab.Local", 443) == "https://ogk-lab.local"
    for bad in ("", "https://192.168.1.50", "192.168.1.50:8443", "0.0.0.0"):
        with pytest.raises(ValueError):
            lan.normalize_public_host(bad)

    srv_root = tmp_path / "srv"
    pkg_dir = tmp_path / "child_pkg"
    first = lan.prepare_lan_environment("192.168.1.50", port=8443, root=srv_root, export_dir=pkg_dir)
    assert first["reused_cert"] is False
    assert first["origin"] == "https://192.168.1.50:8443"
    assert {"localhost", "127.0.0.1", "192.168.1.50"} <= set(first["sans"])
    assert not (pkg_dir / "lan.key").exists()

    # Same host must reuse existing cert & preserve the SPKI pin.
    second = lan.prepare_lan_environment("192.168.1.50", port=8443, root=srv_root, export_dir=pkg_dir)
    assert second["reused_cert"] is True
    assert second["pin"] == first["pin"]

    # Changed host must reissue cert covering the new SAN and refresh child-setup.json.
    third = lan.prepare_lan_environment("ogk-lab.local", port=8443, root=srv_root, export_dir=pkg_dir)
    assert third["reused_cert"] is False
    assert third["origin"] == "https://ogk-lab.local:8443"
    assert {"localhost", "127.0.0.1", "ogk-lab.local"} <= set(third["sans"])
    assert Path(third["cert_path"]).parent == srv_root / "data"
    assert Path(third["key_path"]).parent == srv_root / "data"
    assert Path(third["ca_path"]).parent == srv_root / "data"

    setup_json = json.loads((pkg_dir / "child-setup.json").read_text(encoding="utf-8"))
    assert setup_json["origin"] == "https://ogk-lab.local:8443"
    assert setup_json["pins"] == [third["pin"]]

    # Multi-SAN cert issued by prepare_lan_environment works for both 127.0.0.1 and localhost over real TLS.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        _, port = listener.getsockname()
        server = uvicorn.Server(tls_config(app, "127.0.0.1", port, Path(third["cert_path"]), Path(third["key_path"])))
        worker = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 8
            while not server.started and worker.is_alive() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.started
            ca_bundle = pkg_dir / "lab-ca.pem"
            for host in ("127.0.0.1", "localhost"):
                res = installer.check_server_connection(f"https://{host}:{port}", [third["pin"]], ca_bundle)
                assert res["ok"] is True and res["status"] == 200, res
        finally:
            server.should_exit = True
            worker.join(timeout=8)
            assert not worker.is_alive()

    for item in lan.detect_local_ipv4_candidates():
        assert not item["ip"].startswith(("127.", "169.254."))
    assert lan._is_virtual_or_vpn("Radmin VPN", "26.96.172.216") is True
    assert lan._is_virtual_or_vpn("Wi-Fi", "192.168.1.15") is False


@pytest.mark.skipif(sys.platform != "win32", reason="Windows launcher and PowerShell syntax check")
def test_lan_launcher_bat_and_run_app_ps1_syntax():
    import server.app.serve as serve_mod

    assert callable(getattr(serve_mod, "patch_proactor_winerror_10054", None))

    proc = subprocess.run(
        ["cmd.exe", "/c", str(ROOT / "run_app.bat"), "--lan", "--help"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "--prepare-only" in proc.stdout

    raw_ps1 = (ROOT / "run_app.ps1").read_bytes()
    assert raw_ps1.startswith(b"\xef\xbb\xbf")
    ps1_text = raw_ps1.decode("utf-8-sig")
    assert "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8" in ps1_text
    assert "$OutputEncoding = [System.Text.Encoding]::UTF8" in ps1_text
    assert "serve_quiet.py" not in ps1_text
    assert "-m server.app.serve" in ps1_text
    assert "sqlite:///data/demo.sqlite3" in ps1_text
    assert r"data\lab-cert.pem" in ps1_text
    assert r"data\lab.key" in ps1_text
    assert r"data\lab-ca.pem" in ps1_text

    ps_check = (
        "$errors = $null; $tokens = $null; "
        f"[System.Management.Automation.Language.Parser]::ParseFile({installer.quote_ps_literal(ROOT / 'run_app.ps1')}, [ref]$tokens, [ref]$errors) | Out-Null; "
        "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.Message }; exit 1 }"
    )
    code, out = installer.run_ps_encoded(ps_check, cwd=ROOT)
    assert code == 0, out


def test_unified_launcher_stdlib_parent_client_bat_and_gui(app, client, tmp_path, monkeypatch):
    import tkinter as tk
    import start_openguardkids as hub
    from conftest import PASSWORD

    # Unified launcher must only depend on stdlib, install_child_agent, and tkinter.
    source = (ROOT / "start_openguardkids.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= sys.stdlib_module_names | {"install_child_agent", "tkinter"}

    # Parent login, child lookup, pairing code creation, and device listing over pinned TLS.
    from dataclasses import replace

    app.state.clock = time.time
    parent(client)
    kid = child(client, "Bé An")
    with tls_server(app, tmp_path) as (origin, pin, ca_path):
        app.state.settings = replace(app.state.settings, origin=origin)
        with pytest.raises(ssl.SSLCertVerificationError):
            hub.PinnedParentClient(origin, ["A" * 43 + "="], ca_path).login("parent.one", PASSWORD)

        pclient = hub.PinnedParentClient(origin, [pin], ca_path)
        session_view = pclient.login("parent.one", PASSWORD)
        assert session_view["role"] == "parent"
        kids = pclient.list_children()
        assert [row["id"] for row in kids] == [kid["id"]]
        created = pclient.create_pairing_code(kid["id"])
        assert len(created["code"]) == 8
        assert pclient.list_devices(kid["id"]) == []

    # Consolidated run_app.bat is the only root .bat and obsolete launchers/helpers are removed.
    for removed in (
        "start_openguardkids.bat",
        "run_lan_server.bat",
        "run_python_test.bat",
        "install_child_agent.bat",
        "run_openguardkids.py",
        "serve_quiet.py",
    ):
        assert not (ROOT / removed).exists(), removed

    if sys.platform == "win32":
        proc = subprocess.run(
            ["cmd.exe", "/c", str(ROOT / "run_app.bat"), "--status"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert '"venv_ready": true' in proc.stdout

        test_proc = subprocess.run(
            ["cmd.exe", "/c", str(ROOT / "run_app.bat"), "--test", "--collect-only", "-q", "tests/test_tls_integration.py"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        assert test_proc.returncode == 0, test_proc.stdout + test_proc.stderr
        assert "test_https_with_lab_ca_and_hostname_verification" in test_proc.stdout

        help_proc = subprocess.run(
            ["cmd.exe", "/c", str(ROOT / "run_app.bat"), "--help"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        assert help_proc.returncode == 0, help_proc.stdout + help_proc.stderr
        assert "lan-parent" in help_proc.stdout and "lan-child" in help_proc.stdout

        bat_dir = tmp_path / "bat_direct (3)"
        bat_dir.mkdir()
        shutil.copy2(ROOT / "run_app.bat", bat_dir / "run_app.bat")
        (bat_dir / "run_app.ps1").write_text(
            "param([int]$Port = 8443, [switch]$NoBrowser, [string]$CaFile = '')\n"
            "Write-Output \"DIRECT:${Port}:${NoBrowser}:${CaFile}\"\n",
            encoding="utf-8",
        )
        direct_proc = subprocess.run(
            ["cmd.exe", "/c", "call", str(bat_dir / "run_app.bat"), "--direct", "-NoBrowser", "-Port", "9443", "-CaFile", "a b (3).pem"],
            cwd=str(bat_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        assert direct_proc.returncode == 0, direct_proc.stdout + direct_proc.stderr
        assert "DIRECT:9443:True:a b (3).pem" in direct_proc.stdout

        legacy_proc = subprocess.run(
            ["cmd.exe", "/c", "call", str(bat_dir / "run_app.bat"), "-Port", "9555"],
            cwd=str(bat_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        assert legacy_proc.returncode == 0, legacy_proc.stdout + legacy_proc.stderr
        assert "DIRECT:9555:False:" in legacy_proc.stdout

        fallback_proc = subprocess.run(
            ["cmd.exe", "/c", "call", str(bat_dir / "run_app.bat")],
            cwd=str(bat_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        assert fallback_proc.returncode == 0, fallback_proc.stdout + fallback_proc.stderr
        assert "DIRECT:8443:False:" in fallback_proc.stdout

    # Tkinter GUI smoke test
    monkeypatch.setattr(hub, "detect_lan_candidates_safe", lambda _root=ROOT: [{"interface": "Wi-Fi", "ip": "192.168.1.15"}])
    monkeypatch.setattr(installer, "find_all_users_pythons", lambda: [])
    monkeypatch.setattr(installer, "list_standard_user_accounts", lambda: ["be.an"])
    monkeypatch.setattr(hub, "collect_system_status", lambda _root=ROOT: {
        "venv_ready": True, "venv_python": "", "demo_db_exists": True,
        "lan_cert_ready": False, "lab_cert_ready": True, "bundle_ready": False,
        "bundle_dir": str(ROOT / "OpenGuardKids-ChildInstaller"),
        "child_service_state": "Chưa cài đặt", "child_install_exists": False,
    })
    def verify_hub_gui(self):
        self.update_idletasks()
        assert self.winfo_reqheight() <= 520
        assert self.winfo_reqwidth() <= 760

        def walk(w):
            yield w
            for c in w.winfo_children():
                yield from walk(c)

        widgets = list(walk(self))
        assert not any(type(w).__name__ in {"Notebook", "Canvas"} for w in widgets)
        buttons = {w.cget("text"): w for w in widgets if type(w).__name__ in {"Button", "TButton"} and "text" in w.keys()}
        assert {"Xem nhật ký", "Nâng cao..."} <= set(buttons)
        assert "Mở gói Máy Con" not in buttons
        if any(w.winfo_ismapped() and w.cget("text") == "Tải hồ sơ từ Web" for w in buttons.values()):
            assert {"Tải hồ sơ từ Web", "Ghép đôi & Chạy Máy Con", "Hoặc nhập mã 8 ký tự"} <= set(buttons)
        radios = [w.cget("text") for w in widgets if type(w).__name__ == "Radiobutton"]
        assert len(radios) == 3
        buttons["Xem nhật ký"].invoke()
        self.update_idletasks()
        buttons["Nâng cao..."].invoke()
        self.update_idletasks()
        adv_widgets = list(walk(self))
        adv_buttons = {w.cget("text"): w for w in adv_widgets if type(w).__name__ in {"Button", "TButton"} and "text" in w.keys()}
        assert {"Xuất gói .zip cho máy khác", "Cài cố định Windows Service (VM)"} <= set(adv_buttons)
        self.destroy()

    monkeypatch.setattr(tk.Tk, "mainloop", verify_hub_gui)
    import gc
    try:
        for mode in ("localhost", "lan-parent", "lan-child"):
            assert hub.main(["--gui", "--mode", mode]) == 0
            gc.collect()
    except tk.TclError as exc:
        if "no display" in str(exc).lower():
            pytest.skip(f"Tk display unavailable: {exc}")
        raise


def test_unified_launcher_three_modes_cli_and_no_browser(app, tmp_path, monkeypatch):
    import webbrowser
    import start_openguardkids as hub

    opened: list[str] = []
    monkeypatch.setattr(webbrowser, "open", lambda url: (opened.append(url), True)[1])

    class FakeProc:
        pid = 99999
        returncode = 0

        def poll(self):
            return None

        def wait(self, timeout=None):
            return 0

        def terminate(self):
            pass

        def kill(self):
            pass

    stopped: list[object] = []
    monkeypatch.setattr(hub, "stop_server_process", lambda p: (stopped.append(p), bool(p))[1])

    # Mode 1 (localhost) with browser open vs --no-browser
    launched: list[dict] = []

    def fake_launch(*, mode, public_host="localhost", port=8443, root=ROOT, stream_output=False):
        launched.append({"mode": mode, "public_host": public_host, "port": port})
        return FakeProc()

    monkeypatch.setattr(hub, "launch_server_process", fake_launch)
    monkeypatch.setattr(
        hub,
        "wait_for_server_ready",
        lambda origin, **kw: {"ok": True, "origin": origin, "pin": "A" * 43 + "=", "ca_pem": str(tmp_path / "ca.pem")},
    )
    assert hub.main(["--mode", "localhost"]) == 0
    assert launched[-1] == {"mode": "local", "public_host": "localhost", "port": 8443}
    assert opened == ["https://localhost:8443"]

    opened.clear()
    assert hub.main(["--mode", "localhost", "--no-browser"]) == 0
    assert opened == []

    # Mode 2 (lan-parent) prepares LAN bundle/cert, starts LAN server, and opens LAN URL
    monkeypatch.setattr(
        hub,
        "prepare_parent_lan_via_subprocess",
        lambda host, port=8443, export_dir=None, root=ROOT: {
            "origin": f"https://{host}:{port}",
            "public_host": host,
            "port": port,
            "pin": "B" * 43 + "=",
            "cert_path": str(tmp_path / "lan-cert.pem"),
            "ca_path": str(tmp_path / "lan-ca.pem"),
            "export_dir": str(tmp_path / "bundle"),
            "bundle_files": 51,
        },
    )
    assert hub.main(["--mode", "lan-parent", "--host", "192.168.1.50", "--port", "8443"]) == 0
    assert launched[-1] == {"mode": "lan", "public_host": "192.168.1.50", "port": 8443}
    assert opened == ["https://192.168.1.50:8443"]

    # Mode 3 (lan-child) checks real TLS server and opens child web URL
    opened.clear()
    with tls_server(app, tmp_path) as (origin, pin, ca_path):
        assert hub.main(["--mode", "lan-child", "--host", origin, "--pin", pin, "--ca", str(ca_path)]) == 0
        assert opened == [origin + "/"]
        opened.clear()
        assert hub.main(["--mode", "lan-child", "--host", origin, "--pin", pin, "--ca", str(ca_path), "--no-browser"]) == 0
        assert opened == []

    # --cli interactive menu: select mode 1, dedicated stop server (6), then exit 0
    inputs = iter(["1", "6", "0"])
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(inputs))
    monkeypatch.setattr(hub, "collect_system_status", lambda _root=ROOT: {
        "venv_ready": True, "demo_db_exists": True, "bundle_ready": True,
    })
    assert hub.main(["--cli"]) == 0
    assert opened == ["https://localhost:8443"]
    assert len(stopped) >= 2


def test_clixml_cleanup_utf8_env_and_cmd_stop_controls(monkeypatch):
    import base64
    import io
    from threading import Event
    import start_openguardkids as hub

    # 1. PowerShell CLIXML progress output on stderr or stdout must be completely stripped.
    seen_scripts: list[str] = []

    def fake_run(cmd, **kwargs):
        if "-EncodedCommand" in cmd:
            encoded = cmd[cmd.index("-EncodedCommand") + 1]
            seen_scripts.append(base64.b64decode(encoded).decode("utf-16-le"))
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="be.an\n#< CLIXML\n<Objs Version=\"1.1.0.1\">\n<Obj S=\"progress\"/>\n</Objs>\nbe.minh\n",
            stderr="#< CLIXML\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><Obj S=\"progress\"/></Objs>",
        )

    monkeypatch.setattr(installer.sys, "platform", "win32")
    monkeypatch.setattr(installer.subprocess, "run", fake_run)
    users = installer.list_standard_user_accounts()
    assert users == ["be.an", "be.minh"]
    assert any("$ProgressPreference = 'SilentlyContinue'" in s for s in seen_scripts)
    assert any("[System.Text.Encoding]::UTF8" in s for s in seen_scripts)

    # 2. run_ps_encoded(stdout_only=True) ignores stderr CLIXML and stdout_only=False cleans XML blocks too.
    code, out_only = installer.run_ps_encoded("Write-Output 'ok'", stdout_only=True)
    assert code == 0 and out_only == "be.an\nbe.minh"

    # 2b. A thrown PowerShell error only exists inside the stderr CLIXML; it must reach the user.
    thrown = (
        "#< CLIXML\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">"
        "<Obj S=\"progress\"/><S S=\"warning\">Tạm dừng &amp; thử lại</S>"
        "<S S=\"Error\">Python and Tk check failed (1)._x000D__x000A_</S>"
        "<S S=\"Error\">At C:\\OGK\\scripts\\Install-WindowsAgent.ps1:168 char:1_x000D__x000A_</S>"
        "<S S=\"Error\">+ Assert-NativeSuccess 'Python and Tk check'_x000D__x000A_</S>"
        "<S S=\"Error\">    + CategoryInfo          : OperationStopped: (:) [], RuntimeException_x000D__x000A_</S>"
        "<S S=\"Error\">At least one pin is required._x000D__x000A_</S></Objs>"
    )
    assert installer._clean_ps_lines("ok\n" + thrown) == [
        "ok", "[CẢNH BÁO] Tạm dừng & thử lại", "[LỖI] Python and Tk check failed (1).",
        "[LỖI] At least one pin is required."]
    friendly = installer.friendly_error("\n".join(installer._clean_ps_lines(thrown)))
    assert friendly.startswith("Bản Python trên máy thiếu Tcl/Tk") and "Python and Tk check failed" in friendly

    # 3. launch_server_process sets PYTHONUTF8=1 and PYTHONIOENCODING=utf-8.
    captured_env: list[dict] = []
    monkeypatch.setattr(hub.subprocess, "Popen", lambda *a, **kw: (captured_env.append(kw["env"]), object())[1])
    hub.launch_server_process(mode="local", stream_output=False)
    assert captured_env[-1]["PYTHONUTF8"] == "1"
    assert captured_env[-1]["PYTHONIOENCODING"] == "utf-8"

    # 4. CMD foreground wait supports interactive 'stop' command to cleanly terminate server.
    done_ev = Event()

    class BlockingProc:
        pid = 54321
        returncode = None

        def poll(self):
            return 0 if done_ev.is_set() else None

        def wait(self, timeout=None):
            assert done_ev.wait(timeout=5)
            return 1

    class TtyInput(io.StringIO):
        def isatty(self):
            return True

    stopped_procs: list[object] = []
    monkeypatch.setattr(hub, "stop_server_process", lambda p: (stopped_procs.append(p), done_ev.set(), True)[2])
    proc = BlockingProc()
    logs: list[str] = []
    rc = hub.wait_for_server_in_cmd(proc, stdin_stream=TtyInput("stop\n"), log_fn=logs.append)
    assert rc == 0
    assert stopped_procs == [proc]
    assert any("stop" in line.lower() for line in logs)


def test_export_progress_pdf_script(tmp_path):
    from scripts import export_progress_pdf as exporter

    rendered_html = exporter.build_progress_html(
        "Xem [`start_openguardkids.py`](../start_openguardkids.py) và `docs/PROGRESS.pdf`.",
        generated_at="25/11/2026 09:20",
    )
    assert "<code>start_openguardkids.py</code>" in rendered_html
    assert "<code>docs/PROGRESS.pdf</code>" in rendered_html
    assert "@@OGKTOK" not in rendered_html

    out_pdf = tmp_path / "progress_check.pdf"
    result = exporter.export_progress_pdf(ROOT / "docs" / "PROGRESS.md", out_pdf)
    assert result == out_pdf.resolve()
    raw = out_pdf.read_bytes()
    assert raw.startswith(b"%PDF-") and len(raw) > 5000


def test_user_mode_web_profile_pairing_heartbeat_and_code_pairing(app, client, tmp_path):
    """Test both 1-Click Web profile pairing and direct 8-char code pairing with real EmbeddedChildRunner."""
    from dataclasses import replace

    import start_openguardkids as hub
    from agent.user_runner import EmbeddedChildRunner, read_runner_profile
    from conftest import PASSWORD

    app.state.clock = time.time
    parent(client)
    kid1 = child(client, "Bé An")
    kid2 = child(client, "Bé Bình")

    with tls_server(app, tmp_path) as (origin, pin, ca_path):
        app.state.settings = replace(app.state.settings, origin=origin)
        # 1. Cách 1: Login via PinnedParentClient -> fetch Web profiles -> pair kid2 -> real heartbeat + safe lock_now.
        pclient = hub.PinnedParentClient(origin, [pin], ca_path)
        pclient.login("parent.one", PASSWORD)
        kids = pclient.list_children()
        assert {row["id"] for row in kids} == {kid1["id"], kid2["id"]}
        assert {row["nickname"] for row in kids} == {"Bé An", "Bé Bình"}
        created = pclient.create_pairing_code(kid2["id"], consent_version="privacy-v1")

        rt1 = tmp_path / "rt_web"
        runner = EmbeddedChildRunner(origin, [pin], ca_path, runtime_dir=rt1, child_name=kid2["nickname"])
        try:
            runner.enroll(created["code"], child_name=kid2["nickname"])
            runner.start(wait_sync_seconds=8.0)

            snap = runner.status_snapshot()
            assert snap["enrolled"] is True
            assert snap["running"] is True
            assert snap["online"] is True
            assert snap["child_id"] == kid2["id"]
            assert snap["child_name"] == "Bé Bình"
            assert snap["policy_version"] >= 1
            device_id = snap["device_id"]

            # Profile metadata must NEVER store secrets/tokens.
            meta_raw = (rt1 / "profile.json").read_text(encoding="utf-8")
            assert "access_token" not in meta_raw and "refresh_token" not in meta_raw and PASSWORD not in meta_raw
            assert read_runner_profile(rt1)["device_id"] == device_id

            # Verify Web Dashboard /devices and /agent-status show active Online device.
            listed = pclient.list_devices(kid2["id"])
            assert [d["id"] for d in listed] == [device_id]
            assert listed[0]["status"] == "active"
            agent_status = expect(client.get(f"{API}/devices/{device_id}/agent-status"), 200)
            assert agent_status["agent_state"] == "active"
            assert agent_status["policy_version"] >= 1
            assert agent_status["tray_present"] is True

            # Verify lock_now triggers safe simulated lock instead of LockWorkStation().
            cmd_body = {"operation_id": str(uuid4()), "device_id": device_id, "kind": "lock_now"}
            expect(mutation(client, "POST", "/commands", cmd_body, headers={"Origin": origin}), 201)
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and not runner.status_snapshot()["simulated_locked"]:
                time.sleep(0.1)
            assert runner.status_snapshot()["simulated_locked"] is True

            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                if expect(client.get(f"{API}/commands/{cmd_body['operation_id']}"), 200)["status"] == "applied":
                    break
                time.sleep(0.1)
            assert expect(client.get(f"{API}/commands/{cmd_body['operation_id']}"), 200)["status"] == "applied"
            runner.dismiss_simulated_lock()
            assert runner.status_snapshot()["simulated_locked"] is False

            # Child requests more_time over real Agent loop.
            runner.request_more_time()
            deadline = time.monotonic() + 8.0
            reqs = []
            while time.monotonic() < deadline:
                reqs = expect(client.get(f"{API}/children/{kid2['id']}/agent-requests"), 200)["items"]
                if reqs:
                    break
                time.sleep(0.1)
            assert any(r["kind"] == "more_time" for r in reqs)
        finally:
            runner.disconnect()
            assert not (rt1 / "profile.json").exists()

        # 2. Cách 2: Direct 8-char code pairing via ChildRunnerProcess (--stdio subprocess).
        code_direct = pclient.create_pairing_code(kid1["id"], consent_version="privacy-v1")["code"]
        rt2 = tmp_path / "rt_code"
        proc_runner = hub.ChildRunnerProcess(ROOT, runtime_dir=rt2)
        events_seen: list[dict] = []
        try:
            proc_runner.start(
                origin=origin,
                pins=[pin],
                ca_pem=ca_path,
                code=code_direct,
                child_name="",
                on_event=events_seen.append,
            )
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if any(
                    e.get("event") in {"started", "status"}
                    and isinstance(e.get("data"), dict)
                    and e["data"].get("online")
                    and e["data"].get("policy_version", 0) >= 1
                    for e in events_seen
                ):
                    break
                time.sleep(0.1)
            started_snaps = [
                e["data"] for e in events_seen
                if e.get("event") in {"started", "status"} and isinstance(e.get("data"), dict) and e["data"].get("online")
            ]
            assert started_snaps, events_seen
            dev_code_id = started_snaps[-1]["device_id"]
            assert expect(client.get(f"{API}/devices/{dev_code_id}/agent-status"), 200)["agent_state"] == "active"
        finally:
            proc_runner.disconnect()


def test_export_child_zip_package_excludes_secrets(tmp_path):
    """Verify OpenGuardKids-ChildPC.zip has 1 main launcher and zero secret files."""
    import zipfile

    ca = trustme.CA()
    cert = ca.issue_cert("ogk-lab.local")
    ca_file = tmp_path / "ca.pem"
    cert_file = tmp_path / "cert.pem"
    ca.cert_pem.write_to_path(ca_file)
    cert.cert_chain_pems[0].write_to_path(cert_file)
    expected_pin = spki_pin(ssl.PEM_cert_to_DER_cert(cert_file.read_text(encoding="utf-8")))

    zip_out = tmp_path / installer.DEFAULT_CHILD_ZIP_NAME
    res = installer.export_child_zip(
        zip_out,
        origin="https://ogk-lab.local:8443",
        ca_pem=ca_file,
        cert_pem=cert_file,
        source_root=ROOT,
    )
    assert Path(res["zip_path"]) == zip_out
    assert zip_out.is_file() and res["size_bytes"] > 10_000

    with zipfile.ZipFile(zip_out, "r") as zf:
        assert zf.testzip() is None
        names = zf.namelist()
        assert [n for n in names if n.lower().endswith(".bat")] == ["Chay_May_Con.bat"]
        for required in (
            "Chay_May_Con.bat",
            "start_openguardkids.py",
            "install_child_agent.py",
            "agent/user_runner.py",
            "agent/runtime.py",
            "server/app/policy.py",
            "scripts/Install-WindowsAgent.ps1",
            "lab-ca.pem",
            "lab-cert.pem",
            "child-setup.json",
        ):
            assert required in names, required
        setup_data = json.loads(zf.read("child-setup.json").decode("utf-8"))
        assert setup_data["origin"] == "https://ogk-lab.local:8443"
        assert setup_data["pins"] == [expected_pin]
        for name in names:
            low = name.lower()
            assert not low.endswith((".key", ".sqlite3", ".sqlite3-shm", ".sqlite3-wal", ".pyc")), name
            assert not low.startswith(("data/", ".ogk-child-runtime/", "dashboard/", "tests/", "docs/", "thang/")), name
            assert "demo-master.key" not in low and "demo.sqlite3" not in low, name

    if sys.platform == "win32":
        zip_cli = tmp_path / "cli_out.zip"
        proc = subprocess.run(
            [
                "cmd.exe", "/c", str(ROOT / "run_app.bat"),
                "--child", "export-zip",
                "--dest", str(zip_cli),
                "--origin", "https://ogk-lab.local:8443",
                "--cert", str(cert_file),
                "--ca", str(ca_file),
                "--overwrite",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert zip_cli.is_file()






