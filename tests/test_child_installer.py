"""Automated tests for the dedicated child-PC installer program and batch launcher."""
import ast
import datetime as dt
import json
from pathlib import Path
import ssl
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest
import trustme

import install_child_agent as installer
from agent.transport import spki_pin
from conftest import ROOT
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
        "lab-ca.pem",
        "lab-cert.pem",
        "child-setup.json",
    ):
        assert (dest / rel).is_file(), rel

    # Must NEVER include private keys, database, dashboard, or tests.
    for forbidden in ("lab.key", "demo-master.key", "demo.sqlite3", "dashboard", "tests"):
        assert not (dest / forbidden).exists(), forbidden

    loaded = installer.detect_local_defaults(dest)
    assert loaded["origin"] == "https://ogk-lab.local:8443"
    assert loaded["pins"] == result["pins"]
    assert Path(loaded["ca_pem"]) == dest / "lab-ca.pem"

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

    bat = ROOT / "install_child_agent.bat"
    proc = subprocess.run(
        ["cmd.exe", "/c", str(bat), "pin", "--cert", str(cert_file)],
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

