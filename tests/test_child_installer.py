"""Automated tests for the dedicated child-PC installer program and batch launcher."""
import ast
import datetime as dt
import json
from pathlib import Path
import site
import socket
import ssl
import subprocess
import sys
from threading import Event, Thread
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


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell and Windows file sharing")
def test_uninstall_retries_a_busy_module_in_one_invocation(tmp_path):
    # Execute only the two real cleanup functions, without touching SCM or Program Files.
    script = (ROOT / "scripts" / "Install-WindowsAgent.ps1").read_text(encoding="utf8")
    functions = "\n".join(script[script.index("function " + name + "("):].split("\n}", 1)[0] + "\n}"
                          for name in ("Assert-PlainDirectory", "Remove-AgentDirectory"))
    check = functions + r"""
$ErrorActionPreference = 'Stop'
$install = Join-Path (Get-Location).Path 'fixture'
$data = Join-Path (Get-Location).Path 'fixture-data'
$timer = [Diagnostics.Stopwatch]::StartNew()
New-Item -ItemType File -Path 'ready' | Out-Null
Remove-AgentDirectory $install
if ($timer.ElapsedMilliseconds -lt 450) { throw 'No retry observed.' }
"""
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    (fixture / "_rust.pyd").write_bytes(b"inert")
    with (fixture / "_rust.pyd").open("rb") as module:
        stop = Event()

        def release_when_ready():
            while not (tmp_path / "ready").exists():
                if stop.wait(0.05):
                    return
            if not stop.wait(1.2):
                module.close()

        release = Thread(target=release_when_ready)
        release.start()
        try:
            code, out = installer.run_ps_encoded(check, cwd=tmp_path, timeout=45)
        finally:
            stop.set()
            release.join()
    assert code == 0, out
    assert not fixture.exists()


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

    chain_bytes = rsa_cert.cert_chain_pems[0].bytes() + b"\n" + ca.cert_pem.bytes()
    assert installer.spki_pin_from_cert_bytes(chain_bytes) == expected_rsa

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

    def der_tlv(tag: int, body: bytes) -> bytes:
        n = len(body)
        if n < 0x80:
            ln = bytes([n])
        else:
            raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
            ln = bytes([0x80 | len(raw)]) + raw
        return bytes([tag]) + ln + body

    spki_der = ec_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    alg_id = der_tlv(0x30, b"\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02")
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


def test_web_filter_scripts_save_intent_and_validate_upstream():
    auto = installer.build_f2_network_ps_script(
        action="Auto", interface_alias="Wi-Fi 2", upstream=" 10.73.158.90 ",
        manage_browser_dns=True, allow_additional_adapters=True, apply=True,
    )
    assert "-Action 'Auto'" in auto and "-InterfaceAlias 'Wi-Fi 2'" in auto
    assert "-Upstream '10.73.158.90'" in auto and "-UpstreamPort 53" in auto
    assert auto.endswith("-ManageBrowserDns -AllowAdditionalAdapters -Apply")

    off = installer.build_f2_network_ps_script(action="AutoOff", apply=True)
    assert off.endswith("-Action 'AutoOff' -Apply") and "-Upstream" not in off

    for bad in ("127.0.0.1", "0.0.0.0", "not-an-ip", ""):
        with pytest.raises(ValueError):
            installer.build_f2_network_ps_script(action="Auto", interface_alias="Wi-Fi", upstream=bad)
    with pytest.raises(ValueError):
        installer.build_f2_network_ps_script(action="Auto", interface_alias=" ", upstream="1.1.1.1")
    with pytest.raises(ValueError):
        installer.build_f2_network_ps_script(action="Wipe")


def test_web_filter_defaults_prefer_real_adapter_and_its_resolver():
    rows = [
        {"name": "Radmin VPN", "description": "Famatech Radmin VPN Ethernet Adapter",
         "gateway": "26.0.0.1", "metric": 9257, "dns": []},
        {"name": "Ethernet 2", "description": "VirtualBox Host-Only Ethernet Adapter",
         "gateway": "", "metric": None, "dns": []},
        {"name": "Wi-Fi", "description": "Intel(R) Wi-Fi 6 AX201",
         "gateway": "10.73.158.90", "metric": 35, "dns": ["127.0.0.1", "10.73.158.90"]},
    ]
    chosen = installer.choose_web_filter_defaults(rows)
    assert chosen == {"interface": "Wi-Fi", "upstream": "10.73.158.90", "source": "dns",
                      "others": ["Radmin VPN", "Ethernet 2"]}

    rows[2]["dns"] = ["127.0.0.1"]
    assert installer.choose_web_filter_defaults(rows)["source"] == "gateway"

    lan = {"name": "Ethernet", "description": "Realtek PCIe GbE", "gateway": "192.168.1.1",
           "metric": 25, "dns": ["1.1.1.1"]}
    assert installer.choose_web_filter_defaults([rows[2], lan])["interface"] == "Ethernet"
    assert installer.choose_web_filter_defaults(rows[:2]) is None
    assert installer.choose_web_filter_defaults([]) is None


@pytest.mark.skipif(sys.platform != "win32", reason="pywin32 service host")
def test_install_warms_the_service_up_before_the_scm_30_second_start():
    # A cold first start compiles ~500 modules; under antivirus in a VM it missed the SCM limit.
    script = (ROOT / "scripts" / "Install-WindowsAgent.ps1").read_text(encoding="utf-8")
    assert "--compile-bytecode" in script and "$bootstrap warmup" in script
    assert script.index("$bootstrap warmup") < script.index("New-Service @parameters")
    result = subprocess.run([sys.executable, "-I", "-S", str(ROOT / "agent_bootstrap.py"), "warmup"],
                            capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stderr


def test_web_filter_defaults_accept_hyperv_guest_adapter_but_not_host_switch():
    # Inside a Hyper-V VM the only NIC is the synthetic "Microsoft Hyper-V Network Adapter".
    guest = {"name": "Ethernet", "description": "Microsoft Hyper-V Network Adapter",
             "gateway": "192.168.2.1", "metric": 15, "dns": ["192.168.2.1"]}
    assert installer.choose_web_filter_defaults([guest]) == {
        "interface": "Ethernet", "upstream": "192.168.2.1", "source": "dns", "others": []}
    assert installer.choose_web_filter_defaults([{**guest, "description": "Microsoft Hyper-V Network Adapter #2"}])
    # On a Hyper-V host the switch adapters stay excluded.
    host_switch = {"name": "vEthernet (OGK-LAN)", "description": "Hyper-V Virtual Ethernet Adapter",
                   "gateway": "192.168.2.1", "metric": 15, "dns": ["192.168.2.1"]}
    assert installer.choose_web_filter_defaults([host_switch]) is None
    assert installer.choose_web_filter_defaults(
        [{**host_switch, "description": "Microsoft Hyper-V Network Adapter"}]) is None


def test_web_filter_status_reads_intent_and_backup(tmp_path):
    missing = installer.read_web_filter_status(tmp_path)
    assert missing["known"] is False
    assert "không rõ" in installer.describe_web_filter_status(missing)

    (tmp_path / "config.json").write_text(json.dumps({"origin": "https://x:8443"}), encoding="utf-8")
    off = installer.read_web_filter_status(tmp_path)
    assert off["known"] and not off["configured"] and not off["active"]
    assert installer.describe_web_filter_status(off) == "Lọc website: tắt"

    (tmp_path / "config.json").write_text(json.dumps({
        "origin": "https://x:8443", "dns_auto": {"interface": "Wi-Fi", "upstream": "10.73.158.90", "port": 53},
    }), encoding="utf-8")
    waiting = installer.read_web_filter_status(tmp_path)
    assert waiting["configured"] and not waiting["active"] and waiting["interface"] == "Wi-Fi"
    assert "chờ trẻ đăng nhập" in installer.describe_web_filter_status(waiting)

    (tmp_path / "f2-network-backup.json").write_text("{}", encoding="utf-8")
    assert "ĐANG BẬT (Wi-Fi)" in installer.describe_web_filter_status(installer.read_web_filter_status(tmp_path))


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell parser")
def test_network_scripts_parse_and_auto_dry_run():
    check = (
        "$errors = $null; foreach ($f in @('scripts\\Set-F2LabNetwork.ps1','scripts\\Install-WindowsAgent.ps1')) { "
        "[void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $f).Path, [ref]$null, [ref]$errors); "
        "if ($errors) { throw ('{0}: {1}' -f $f, $errors[0].Message) } }; 'parsed'"
    )
    code, out = installer.run_ps_encoded(check, cwd=ROOT)
    assert code == 0 and "parsed" in out, out
    for action in ("Auto", "AutoOff"):
        kwargs = {"interface_alias": "Wi-Fi", "upstream": "1.1.1.1"} if action == "Auto" else {}
        code, out = installer.run_ps_encoded(installer.build_f2_network_ps_script(action=action, **kwargs), cwd=ROOT)
        assert code == 0 and "No changes without -Apply" in out, out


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
        "lab-ca.pem",
        "lab-cert.pem",
        "child-setup.json",
    ):
        assert (dest / rel).is_file(), rel

    for forbidden in ("lab.key", "demo-master.key", "demo.sqlite3", "dashboard", "tests"):
        assert not (dest / forbidden).exists(), forbidden

    loaded = installer.detect_local_defaults(dest)
    assert loaded["origin"] == "https://ogk-lab.local:8443"
    assert loaded["pins"] == result["pins"]
    assert Path(loaded["ca_pem"]) == dest / "lab-ca.pem"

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
    setup_data = json.loads((bundle_dir / "child-setup.json").read_text(encoding="utf-8"))
    assert setup_data["origin"] == "https://ogk-lab.local:8443"
    assert setup_data["pins"] == [expected_pin]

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
    monkeypatch.setattr(tk.Tk, "mainloop", lambda self: (self.update_idletasks(), self.destroy()))
    try:
        assert installer.main(["--gui"]) == 0
    except tk.TclError as exc:
        if "no display" in str(exc).lower():
            pytest.skip(f"Tk display unavailable: {exc}")
        raise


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

        listed = expect(client.get(f"{API}/devices?child_id={kid['id']}"), 200)["items"]
        assert {item["id"] for item in listed} == {dev1, dev2}
        assert all(item["status"] == "active" for item in listed)

        cmd_body = {"operation_id": str(uuid4()), "device_id": dev1, "kind": "add_15_minutes"}
        expect(mutation(client, "POST", "/commands", cmd_body), 201)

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


@pytest.mark.parametrize("status", [
    {"BackendState": "Stopped", "TailscaleIPs": ["100.101.102.103"]},
    {"BackendState": "Running", "TailscaleIPs": ["fd00::1", "0.0.0.0", "192.168.1.10"]},
    {"BackendState": "NeedsLogin"},
    None,
])
def test_tailscale_rejects_missing_or_inactive_vpn(monkeypatch, status):
    import start_openguardkids as launcher

    def run(args, **kwargs):
        if status is None:
            raise FileNotFoundError
        return subprocess.CompletedProcess(args, 0, json.dumps(status))

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(ValueError, match="Tailscale"):
        launcher.tailscale_ipv4()


def test_tailscale_parent_binds_only_selected_ip(monkeypatch, tmp_path):
    import run_lan_server as lan
    import start_openguardkids as launcher

    ip = "100.101.102.103"
    status = {"BackendState": "Running", "TailscaleIPs": ["fd00::1", ip]}

    def run(args, **kwargs):
        assert args[1:] == ["status", "--json", "--peers=false"]
        return subprocess.CompletedProcess(args, 0, json.dumps(status))

    monkeypatch.setattr(subprocess, "run", run)
    host = launcher.tailscale_ipv4()
    assert host == ip
    bundle = tmp_path / "bundle"
    info = lan.prepare_lan_environment(host, root=tmp_path, export_dir=bundle)
    defaults = installer.detect_local_defaults(bundle)
    assert defaults["origin"] == info["origin"] == f"https://{ip}:8443"
    assert defaults["pins"] == [info["pin"]]
    monkeypatch.setattr(launcher, "prepare_parent_lan_via_subprocess", lambda *args, **kwargs: info)
    monkeypatch.setattr(launcher, "wait_for_server_ready", lambda origin, **kwargs: {"origin": origin})
    monkeypatch.setattr(subprocess, "Popen", lambda args, **kwargs: args)
    readers = []
    result = launcher.execute_mode_pipeline("lan-parent", host=host, root=tmp_path, open_browser=False,
                                            stream_output=True, on_process=readers.append)
    args = result["proc"]
    assert readers == [args]
    assert args[args.index("-ListenHost") + 1] == args[args.index("-PublicHost") + 1] == ip
    assert "0.0.0.0" not in args


def test_lan_certificates_use_data_and_reuse_legacy_paths(tmp_path):
    import run_lan_server as lan
    import start_openguardkids as launcher

    host = "100.100.101.102"
    first = lan.prepare_lan_environment(host, root=tmp_path, export_dir=None)
    for field in ("ca_path", "cert_path", "key_path"):
        path = Path(first[field])
        assert path.parent == tmp_path / "data"
        assert launcher._prefer_root_or_data(tmp_path, path.name) == path
        path.rename(tmp_path / path.name)
    old = lan.prepare_lan_environment(host, root=tmp_path, export_dir=None)
    assert old["reused_cert"] and old["pin"] == first["pin"]
    assert Path(old["cert_path"]).parent == tmp_path


def test_lan_prep_exports_the_public_ca_for_phones(tmp_path):
    import hashlib
    import run_lan_server as lan

    first = lan.prepare_lan_environment("100.100.101.102", root=tmp_path, export_dir=None)
    cer = Path(first["phone_ca_path"])
    assert cer == tmp_path / "data" / "OpenGuardKids-CA.cer"
    data = cer.read_bytes()
    ca = x509.load_pem_x509_certificate(Path(first["ca_path"]).read_bytes())
    # DER of the CA certificate only: no PEM armour, no server certificate, no key material.
    assert data == ca.public_bytes(serialization.Encoding.DER)
    assert b"PRIVATE KEY" not in data and x509.load_der_x509_certificate(data).subject == ca.subject
    # The fingerprints shown are those of the file, as Get-FileHash and Windows certmgr print them.
    assert first["phone_ca_sha256"] == hashlib.sha256(data).hexdigest().upper()
    assert first["phone_ca_thumbprint"] == hashlib.sha1(data).hexdigest().upper()
    text = lan.phone_ca_text(first)
    assert str(cer) in text and first["phone_ca_sha256"] in text

    # Reusing the chain leaves the file alone; a replaced CA replaces the export.
    mtime = cer.stat().st_mtime_ns
    again = lan.prepare_lan_environment("100.100.101.102", root=tmp_path, export_dir=None)
    assert again["phone_ca_sha256"] == first["phone_ca_sha256"] and cer.stat().st_mtime_ns == mtime
    for name in ("lan-ca.key", "lan-ca.pem"):
        (tmp_path / "data" / name).unlink()
    new = lan.prepare_lan_environment("100.100.101.102", root=tmp_path, export_dir=None)
    assert new["phone_ca_sha256"] != first["phone_ca_sha256"]
    assert hashlib.sha256(cer.read_bytes()).hexdigest().upper() == new["phone_ca_sha256"]


def test_lan_address_change_keeps_the_pin_once_a_ca_key_exists(tmp_path):
    import run_lan_server as lan

    # Older layout in the project root: CA, server certificate and key, but no CA key was saved.
    ca = trustme.CA()
    leaf = ca.issue_cert("localhost", "127.0.0.1", "192.168.2.216")
    ca.cert_pem.write_to_path(tmp_path / "lan-ca.pem")
    leaf.cert_chain_pems[0].write_to_path(tmp_path / "lan-cert.pem")
    leaf.private_key_pem.write_to_path(tmp_path / "lan.key")
    old_pin = lan.spki_pin_from_cert_file(tmp_path / "lan-cert.pem")

    same = lan.prepare_lan_environment("192.168.2.216", root=tmp_path, export_dir=None)
    assert same["reused_cert"] and same["pin"] == old_pin and same["pin_changed"] is False
    assert not (tmp_path / "lan-ca.key").exists()

    # Switching to Tailscale: without a CA key the chain must be replaced once, and the caller is told.
    tailscale = lan.prepare_lan_environment("100.100.101.102", root=tmp_path, export_dir=None)
    assert tailscale["pin_changed"] is True and tailscale["pin"] != old_pin
    assert (tmp_path / "lan-ca.key").is_file()
    assert {"192.168.2.216", "100.100.101.102"} <= set(tailscale["sans"])  # old address still served

    # From now on any new address keeps the server key and CA.
    dhcp = lan.prepare_lan_environment("192.168.1.77", root=tmp_path, export_dir=None)
    assert dhcp["pin"] == tailscale["pin"] and dhcp["pin_changed"] is False and not dhcp["reused_cert"]
    assert {"192.168.2.216", "100.100.101.102", "192.168.1.77"} <= set(dhcp["sans"])
    back = lan.prepare_lan_environment("100.100.101.102", root=tmp_path, export_dir=None)
    assert back["reused_cert"] and back["pin"] == tailscale["pin"]
    cert = x509.load_pem_x509_certificate((tmp_path / "lan-cert.pem").read_bytes())
    issuer = x509.load_pem_x509_certificate((tmp_path / "lan-ca.pem").read_bytes())
    cert.verify_directly_issued_by(issuer)

    # A CA key that does not match the CA certificate is never used to sign.
    (tmp_path / "lan-ca.key").write_bytes(trustme.CA().private_key_pem.bytes())
    with pytest.raises(ValueError):
        lan.reissue_leaf((tmp_path / "lan-ca.pem").read_bytes(), (tmp_path / "lan-ca.key").read_bytes(),
                         (tmp_path / "lan.key").read_bytes(), ("localhost",))


def test_lan_server_prep_multi_san_reuse_and_bundle_tls(app, tmp_path):
    import uvicorn
    from threading import Thread
    import run_lan_server as lan
    from server.app.serve import tls_config

    assert lan.build_lan_origin("192.168.1.50", 8443) == "https://192.168.1.50:8443"
    assert lan.build_lan_origin("OGK-Lab.Local", 443) == "https://ogk-lab.local"
    assert lan.build_lan_origin("fd00::50", 8443) == "https://[fd00::50]:8443"
    ipv6 = lan.prepare_lan_environment("fd00::50", root=tmp_path / "ipv6", export_dir=None)
    assert ipv6["listen_host"] == "::"
    assert "fd00::50" in ipv6["sans"]

    vpn = lan.prepare_lan_environment("100.100.101.102", root=tmp_path / "vpn",
                                      export_dir=tmp_path / "vpn-child", bind_ip=True)
    assert vpn["listen_host"] == vpn["public_host"] == "100.100.101.102"
    assert vpn["origin"] == "https://100.100.101.102:8443"
    assert "100.100.101.102" in vpn["sans"]
    vpn_args = lan.build_run_app_ps_args(vpn)
    assert vpn_args[vpn_args.index("-ListenHost") + 1] == "100.100.101.102"
    with pytest.raises(ValueError, match="--bind-ip"):
        lan.prepare_lan_environment("ogk-lab.local", root=tmp_path, export_dir=None, bind_ip=True)
    for bad in ("", "https://192.168.1.50", "192.168.1.50:8443", "0.0.0.0"):
        with pytest.raises(ValueError):
            lan.normalize_public_host(bad)

    srv_root = tmp_path / "srv"
    pkg_dir = tmp_path / "child_pkg"
    first = lan.prepare_lan_environment("192.168.1.50", port=8443, root=srv_root, export_dir=pkg_dir)
    assert first["reused_cert"] is False
    assert first["origin"] == "https://192.168.1.50:8443"
    assert first["listen_host"] == "0.0.0.0"
    assert {"localhost", "127.0.0.1", "192.168.1.50"} <= set(first["sans"])
    assert not (pkg_dir / "lan.key").exists()

    second = lan.prepare_lan_environment("192.168.1.50", port=8443, root=srv_root, export_dir=pkg_dir)
    assert second["reused_cert"] is True
    assert second["pin"] == first["pin"]

    third = lan.prepare_lan_environment("ogk-lab.local", port=8443, root=srv_root, export_dir=pkg_dir)
    assert third["reused_cert"] is False
    assert third["origin"] == "https://ogk-lab.local:8443"
    # A new address only adds a SAN: same server key (pin) and CA, the first address still covered.
    assert third["pin"] == first["pin"] and third["pin_changed"] is False
    assert {"localhost", "127.0.0.1", "ogk-lab.local", "192.168.1.50"} <= set(third["sans"])
    assert Path(third["ca_path"]).read_bytes() == Path(first["ca_path"]).read_bytes()
    assert not (pkg_dir / "lan-ca.key").exists() and not list(pkg_dir.rglob("*.key"))

    setup_json = json.loads((pkg_dir / "child-setup.json").read_text(encoding="utf-8"))
    assert setup_json["origin"] == "https://ogk-lab.local:8443"
    assert setup_json["pins"] == [third["pin"]]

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
            # The reissued certificate also passes default (strict on Python 3.13+) verification.
            strict = ssl.create_default_context(cafile=str(ca_bundle))
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with strict.wrap_socket(raw, server_hostname="localhost") as tls:
                    assert tls.version() in ("TLSv1.2", "TLSv1.3")
        finally:
            server.should_exit = True
            worker.join(timeout=8)
            assert not worker.is_alive()

    for item in lan.detect_local_ipv4_candidates():
        assert not item["ip"].startswith(("127.", "169.254."))
    assert lan._is_virtual_or_vpn("Radmin VPN", "26.96.172.216") is True
    assert lan._is_virtual_or_vpn("Wi-Fi", "192.168.1.15") is False
    # NordVPN's NordLynx adapter uses a private 10.5.0.x address; it must not be picked as the LAN IP.
    assert lan._is_virtual_or_vpn("NordLynx", "10.5.0.2") is True
    assert lan._is_virtual_or_vpn("ProtonVPN", "10.2.0.2") is True


@pytest.mark.skipif(sys.platform != "win32", reason="Windows launcher and PowerShell syntax check")
def test_lan_launcher_bat_and_run_app_ps1_syntax():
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

    ps_check = (
        "$errors = $null; $tokens = $null; "
        f"[System.Management.Automation.Language.Parser]::ParseFile({installer.quote_ps_literal(ROOT / 'run_app.ps1')}, [ref]$tokens, [ref]$errors) | Out-Null; "
        "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.Message }; exit 1 }"
    )
    code, out = installer.run_ps_encoded(ps_check, cwd=ROOT)
    assert code == 0, out


@pytest.mark.skipif(sys.platform != "win32", reason="Windows console and PowerShell UTF-8 verification")
def test_startup_cmd_and_powershell_utf8_encoding(tmp_path):
    import start_openguardkids as launcher

    for text in ((ROOT / "run_app.bat").read_text(encoding="utf-8"), installer.CHILD_LAUNCHER_BAT):
        assert "chcp 65001" in text
        assert "PYTHONUTF8=1" in text
        assert "PYTHONIOENCODING=utf-8" in text
    assert "chcp 65001" in installer.CHAY_MAY_CON_BAT
    assert "PYTHONIOENCODING=utf-8" in installer.CHAY_MAY_CON_BAT

    ps1_bytes = (ROOT / "run_app.ps1").read_bytes()
    assert ps1_bytes.startswith(b"\xef\xbb\xbf")
    ps1_text = ps1_bytes.decode("utf-8-sig")
    assert "[Console]::OutputEncoding" in ps1_text
    assert "$OutputEncoding" in ps1_text
    assert '$env:PYTHONUTF8 = "1"' in ps1_text
    assert '$env:PYTHONIOENCODING = "utf-8"' in ps1_text

    start_idx = ps1_text.index("$Utf8NoBom =")
    end_idx = ps1_text.index("$ProjectRoot =")
    utf8_header = ps1_text[start_idx:end_idx]
    probe_ps1 = tmp_path / "utf8_probe.ps1"
    probe_ps1.write_text(
        utf8_header
        + '\nWrite-Host "KHỞI CHẠY HỆ THỐNG OPENGUARD KIDS"\n'
        + 'Write-Host "[1/6] Kiểm tra môi trường & đồng bộ thư viện..."\n'
        + 'Write-Host "Tài khoản demo : demo.parent"\n'
        + 'Write-Host "Mật khẩu mẫu   : DemoPassword123!"\n',
        encoding="utf-8-sig",
    )
    probe_bat = tmp_path / "run_probe.bat"
    probe_bat.write_text(
        "@echo off\r\n"
        "chcp 437 >nul\r\n"
        f'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{probe_ps1}"\r\n',
        encoding="utf-8",
    )
    proc = subprocess.run(
        ["cmd.exe", "/c", str(probe_bat)],
        cwd=str(ROOT),
        env=installer.utf8_subprocess_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=installer.nowin_creationflags(),
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    assert "KHỞI CHẠY HỆ THỐNG OPENGUARD KIDS" in proc.stdout
    assert "[1/6] Kiểm tra môi trường & đồng bộ thư viện..." in proc.stdout
    assert "Tài khoản demo : demo.parent" in proc.stdout
    assert "Mật khẩu mẫu   : DemoPassword123!" in proc.stdout
    assert "\ufffd" not in proc.stdout

    assert launcher.clean_console_stream_line("\x1b[32mINFO:\x1b[0m\rĐang tải...\rĐã sẵn sàng\r\n") == "Đã sẵn sàng"
    bat_status = subprocess.run(
        ["cmd.exe", "/c", str(ROOT / "run_app.bat"), "--status"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=installer.nowin_creationflags(),
        timeout=20,
    )
    assert bat_status.returncode == 0, bat_status.stdout + bat_status.stderr
    assert '"venv_ready"' in bat_status.stdout


def test_child_launcher_selects_service_unless_demo_is_explicit(monkeypatch, tmp_path):
    import start_openguardkids as launcher

    launched = []
    panels = []
    monkeypatch.setattr(launcher, "ROOT", tmp_path)
    monkeypatch.setattr(launcher, "infer_server_trust_defaults", lambda _root: {})
    monkeypatch.setattr(launcher.subprocess, "run",
                        lambda args, **options: launched.append((args, options)) or subprocess.CompletedProcess(args, 0))
    monkeypatch.setattr(launcher, "launch_gui", lambda **options: panels.append(options) or 0)
    ca = tmp_path / "CA file.pem"
    pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    assert launcher.main(["--mode", "lan-child", "--host", "https://ogk-lab.local:8443",
                          "--pin", pin, "--ca", str(ca)]) == 0
    argv, options = launched[0]
    assert argv == [sys.executable, str(tmp_path / "install_child_agent.py"), "--gui",
                    "--origin", "https://ogk-lab.local:8443", "--pin", pin, "--ca", str(ca)]
    assert options["cwd"] == tmp_path
    assert launcher.main(["--panel", "lan-child"]) == 0
    assert launcher.main(["--demo-child"]) == 0
    assert [panel["initial_mode"] for panel in panels] == ["lan-child", "lan-child"]
    assert [panel["demo_child"] for panel in panels] == [False, True]


def test_launcher_reauth_checks_parent_role_and_paired_device(monkeypatch):
    import start_openguardkids as launcher

    child_id = str(uuid4())
    device_id = str(uuid4())
    device = {"id": device_id, "child_id": child_id, "status": "active"}

    class ParentClient:
        def __init__(self, *_args):
            pass

        def login(self, username, _password, _otp):
            return {"role": "child-view" if username == "child" else "parent"}

        def get_device(self, requested_device):
            assert requested_device == device_id
            return device.copy()

    monkeypatch.setattr(launcher, "PinnedParentClient", ParentClient)
    arguments = {
        "origin": "https://ogk-lab.local:8443", "pins": [], "ca_pem": None,
        "child_id": child_id, "device_id": device_id, "username": "parent", "password": "test password",
    }
    assert launcher.verify_parent_unlock(**arguments)[0]
    assert not launcher.verify_parent_unlock(**(arguments | {"username": "child"}))[0]
    device["child_id"] = str(uuid4())
    assert not launcher.verify_parent_unlock(**arguments)[0]
    device["child_id"] = child_id
    device["status"] = "revoked"
    assert not launcher.verify_parent_unlock(**arguments)[0]

    def unavailable(*_args):
        raise OSError("offline")

    monkeypatch.setattr(launcher, "PinnedParentClient", unavailable)
    assert not launcher.verify_parent_unlock(**arguments)[0]


def test_clean_ps_lines_keeps_clixml_errors_and_warnings():
    # powershell.exe -EncodedCommand with redirected stderr reports `throw` only as CLIXML.
    stderr = (
        "#< CLIXML\r\n"
        '<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
        '<Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T></TN></Obj>'
        '<S S="warning">Ki&#7875;m tra m&#7841;ng_x000D__x000A_</S>'
        '<S S="Error">Kh&#244;ng t&#236;m th&#7845;y t&#224;i kho&#7843;n ogk.child_x000D__x000A_</S>'
        '<S S="Error">At line:1 char:200_x000D__x000A_</S>'
        '<S S="Error">+ ... throw _x000D__x000A_</S>'
        '<S S="Error">    + CategoryInfo          : OperationStopped_x000D__x000A_</S>'
        "</Objs>\r\n"
    )
    assert installer._clean_ps_lines("Đang cài\r\n" + stderr) == [
        "Đang cài", "[CẢNH BÁO] Kiểm tra mạng", "[LỖI] Không tìm thấy tài khoản ogk.child"]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell only")
def test_run_ps_encoded_reports_throw_message():
    code, out = installer.run_ps_encoded("throw 'Use a standard local or domain Windows account.'", timeout=60)
    assert code != 0
    assert "[LỖI] Use a standard local or domain Windows account." in out

@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell")
def test_uninstall_window_runs_powershell_directly_and_waits(tmp_path):
    """The Gỡ cài đặt button used cmd.exe /c with escaped quotes; cmd could not find PowerShell."""
    script = installer.build_install_ps_script(action="RemoveService", offline_admin_recovery=True, apply=True)
    command = installer.interactive_window_command(script, cwd=tmp_path)
    assert Path(command[0]).name.lower() == "powershell.exe" and "cmd.exe" not in " ".join(command).lower()
    assert subprocess.list2cmdline(command).count('"') == 0

    for body, expected in (("Write-Output 'ran-ok'", "ran-ok"), ("throw 'boom'", "boom")):
        argv = installer.interactive_window_command(body, cwd=tmp_path)
        done = subprocess.run(argv, input="\n", capture_output=True, text=True, timeout=60)
        output = done.stdout + done.stderr
        assert done.returncode == 0 and expected in output
