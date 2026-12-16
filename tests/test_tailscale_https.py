"""Tailscale HTTPS: browsers get a public certificate on the Tailscale name, agents keep the pinned one."""
import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
from threading import Event, Thread
import time

from alembic import command
from cryptography import x509
from fastapi.testclient import TestClient
import pytest
import trustme
import uvicorn

from agent.transport import spki_pin
from server.app.config import Settings
from server.app.main import create_app
from server.app.serve import NamedCertificate, renew_tailscale_cert, tailscale_cert_command, tls_config

from conftest import API, ORIGIN, child, expect, migration_config, mutation, parent

TS_NAME = "pc.tailnet-1234.ts.net"
TS_ORIGIN = f"https://{TS_NAME}:8443"
TS_IP = "100.101.102.103"


def write_pair(issued, cert, key):
    issued.cert_chain_pems[0].write_to_path(cert)
    issued.private_key_pem.write_to_path(key)


def test_settings_accept_only_bare_extra_origins(config, monkeypatch):
    settings = replace(config, extra_origins=(TS_ORIGIN,))
    assert settings.browser_origins == (ORIGIN, TS_ORIGIN)
    for bad in ("http://pc.ts.net", f"{TS_ORIGIN}/", f"{TS_ORIGIN}/x", "https://user@pc.ts.net"):
        with pytest.raises(ValueError):
            replace(config, extra_origins=(bad,))
    with pytest.raises(ValueError):
        replace(config, extra_origins=[TS_ORIGIN])

    monkeypatch.setenv("OGK_MASTER_KEY", base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())
    monkeypatch.setenv("OGK_DATABASE_URL", config.database_url)
    monkeypatch.setenv("OGK_EXTRA_ORIGINS", f" {TS_ORIGIN} ,, ")
    assert Settings.from_env().extra_origins == (TS_ORIGIN,)
    monkeypatch.delenv("OGK_EXTRA_ORIGINS")
    assert Settings.from_env().extra_origins == ()


def test_tailscale_name_passes_the_origin_check_and_others_do_not(config, clock):
    command.upgrade(migration_config(config.database_url), "head")
    app = create_app(replace(config, extra_origins=(TS_ORIGIN,)), clock=clock)
    with TestClient(app, base_url=ORIGIN) as client:
        parent(client)
        child(client, "Từ IP")
        expect(mutation(client, "POST", "/children", {"nickname": "Từ Tailscale"},
                        headers={"Origin": TS_ORIGIN}), 201)
        for other in ("https://other.invalid", f"https://{TS_NAME}:9443", "null"):
            expect(mutation(client, "POST", "/children", {"nickname": "X"}, headers={"Origin": other}), 403)


def handshake(port, ca_file, server_name):
    context = ssl.create_default_context(cafile=str(ca_file))
    if server_name == "127.0.0.1":
        context.check_hostname = False  # the agent checks the SPKI pin instead
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname=server_name) as tls:
            der = tls.getpeercert(binary_form=True)
            tls.sendall(f"GET {API}/auth/csrf HTTP/1.1\r\nHost: {server_name}\r\nConnection: close\r\n\r\n".encode())
            status = tls.recv(64).split(b"\r\n", 1)[0]
    return x509.load_der_x509_certificate(der), status


def test_sni_serves_the_tailscale_certificate_by_name_and_the_pinned_one_by_ip(app, tmp_path):
    lan_ca, public_ca = trustme.CA(), trustme.CA()
    lan_cert, lan_key = tmp_path / "lan-cert.pem", tmp_path / "lan.key"
    write_pair(lan_ca.issue_cert("127.0.0.1"), lan_cert, lan_key)
    lan_ca.cert_pem.write_to_path(tmp_path / "lan-ca.pem")
    public_ca.cert_pem.write_to_path(tmp_path / "public-ca.pem")
    ts_cert, ts_key = tmp_path / "ts-cert.pem", tmp_path / "ts.key"
    write_pair(public_ca.issue_cert(TS_NAME), ts_cert, ts_key)
    named = NamedCertificate(TS_NAME + ".", ts_cert, ts_key)
    lan_pin = spki_pin(ssl.PEM_cert_to_DER_cert(lan_cert.read_text()))

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(tls_config(app, "127.0.0.1", port, lan_cert, lan_key, named))
        worker = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 8
            while not server.started and worker.is_alive() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.started

            # Agent: connects by IP, so no SNI is sent, and gets the pinned LAN certificate.
            cert, status = handshake(port, tmp_path / "lan-ca.pem", "127.0.0.1")
            assert spki_pin(cert.public_bytes(ssl_der())) == lan_pin and status.endswith(b"200 OK")
            # Browser on the Tailscale name: the publicly trusted certificate, full hostname check.
            cert, status = handshake(port, tmp_path / "public-ca.pem", TS_NAME)
            assert TS_NAME in names(cert) and status.endswith(b"200 OK")
            # Any other name still gets the LAN certificate (and fails a strict browser check).
            with pytest.raises(ssl.SSLCertVerificationError):
                handshake(port, tmp_path / "public-ca.pem", "other.example")

            # A renewal on disk is picked up on the next handshake, without restarting.
            first_serial = cert.serial_number
            time.sleep(0.05)
            write_pair(public_ca.issue_cert(TS_NAME), ts_cert, ts_key)
            renewed, _ = handshake(port, tmp_path / "public-ca.pem", TS_NAME)
            assert renewed.serial_number != first_serial
            # A half-written renewal (certificate without its key) keeps the last good certificate.
            time.sleep(0.05)
            public_ca.issue_cert(TS_NAME).cert_chain_pems[0].write_to_path(ts_cert)
            kept, status = handshake(port, tmp_path / "public-ca.pem", TS_NAME)
            assert kept.serial_number == renewed.serial_number and status.endswith(b"200 OK")
        finally:
            server.should_exit = True
            worker.join(timeout=8)
            assert not worker.is_alive()


def ssl_der():
    from cryptography.hazmat.primitives.serialization import Encoding
    return Encoding.DER


def names(cert):
    return cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)


def test_named_certificate_rejects_bad_input(tmp_path):
    with pytest.raises(ValueError):
        NamedCertificate(TS_NAME, tmp_path / "missing.pem", tmp_path / "missing.key")
    for bad in ("", "https://x", "x:443"):
        with pytest.raises(ValueError):
            NamedCertificate(bad, tmp_path / "a", tmp_path / "b")


@pytest.mark.parametrize("case", ["wrong-name", "expired", "future"])
def test_named_certificate_keeps_last_valid_pair_and_recovers(tmp_path, case):
    ca = trustme.CA()
    cert, key = tmp_path / "web.pem", tmp_path / "web.key"
    write_pair(ca.issue_cert(TS_NAME), cert, key)
    named = NamedCertificate(TS_NAME, cert, key)
    first = named.context
    now = datetime.now(timezone.utc)
    if case == "wrong-name":
        invalid = ca.issue_cert("other.example")
    elif case == "expired":
        invalid = ca.issue_cert(TS_NAME, not_before=now - timedelta(days=4), not_after=now - timedelta(days=2))
    else:
        invalid = ca.issue_cert(TS_NAME, not_before=now + timedelta(days=2))
    write_pair(invalid, cert, key)
    with pytest.raises(ValueError):
        NamedCertificate(TS_NAME, cert, key)
    assert named.reload() and named.context is first
    write_pair(ca.issue_cert(TS_NAME), cert, key)
    assert named.reload() and named.context is not first


def test_renewal_runs_tailscale_cert_and_survives_failures(tmp_path, capsys):
    ca = trustme.CA()
    cert, key = tmp_path / "ts-cert.pem", tmp_path / "ts.key"
    write_pair(ca.issue_cert(TS_NAME), cert, key)
    named = NamedCertificate(TS_NAME, cert, key)
    first = named.context
    stop, calls = Event(), []

    def run(args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            raise OSError("tailscale is not running")
        if len(calls) == 2:
            return subprocess.CompletedProcess(args, 1, "", "certificate not yet available\n")
        time.sleep(0.02)
        write_pair(ca.issue_cert(TS_NAME), cert, key)
        stop.set()
        return subprocess.CompletedProcess(args, 0, "", "")

    renew_tailscale_cert(named, stop, interval=0.01, run=run)
    assert calls[-1] == tailscale_cert_command(TS_NAME, cert, key)
    assert calls[-1][1:] == ["cert", "--cert-file", str(cert), "--key-file", str(key), TS_NAME]
    assert named.context is not first
    out = capsys.readouterr().out
    assert "tailscale is not running" in out and "certificate not yet available" in out


@pytest.fixture
def fake_tailscale(monkeypatch, tmp_path):
    import run_lan_server as lan

    exe = tmp_path / "tailscale.exe"
    exe.write_bytes(b"")
    monkeypatch.setattr(lan, "tailscale_exe", lambda: exe)
    state = {"status": {"BackendState": "Running", "TailscaleIPs": [TS_IP, "fd7a::1"],
                        "Self": {"DNSName": TS_NAME + "."}, "CertDomains": [TS_NAME]},
             "issue": TS_NAME, "cert_rc": 0, "calls": []}
    ca = trustme.CA()

    def run(args, **kwargs):
        state["calls"].append(args[1:])
        if args[1] == "status":
            return subprocess.CompletedProcess(args, 0, json.dumps(state["status"]).encode())
        assert args[1:5] == ["cert", "--cert-file", args[3], "--key-file"] and args[-1] == TS_NAME
        if state["cert_rc"]:
            return subprocess.CompletedProcess(args, state["cert_rc"], "", "500 Internal Server Error\nrate limited\n")
        write_pair(ca.issue_cert(state["issue"]), Path(args[3]), Path(args[5]))
        return subprocess.CompletedProcess(args, 0, "Wrote public cert\n", "")

    monkeypatch.setattr(subprocess, "run", run)
    return state


def test_lan_prep_uses_the_tailscale_certificate_for_browsers(fake_tailscale, tmp_path, monkeypatch):
    import run_lan_server as lan
    import start_openguardkids as launcher

    info = lan.prepare_lan_environment(TS_IP, root=tmp_path, export_dir=tmp_path / "bundle")
    assert info["origin"] == f"https://{TS_IP}:8443"  # agents and the child bundle keep the IP and pin
    assert info["browser_origin"] == TS_ORIGIN and info["https_name"] == TS_NAME and info["https_note"] is None
    assert Path(info["https_cert_path"]).parent == tmp_path / "data"
    assert json.loads((tmp_path / "bundle" / "child-setup.json").read_text(encoding="utf-8"))["origin"] == info["origin"]
    assert TS_ORIGIN in lan.https_text(info) and info["origin"] in lan.https_text(info)

    args = lan.build_run_app_ps_args(info)
    assert args[args.index("-HttpsName") + 1] == TS_NAME
    assert args[args.index("-HttpsCert") + 1] == info["https_cert_path"]
    assert args[args.index("-HttpsKey") + 1] == info["https_key_path"]
    monkeypatch.setattr(subprocess, "Popen", lambda args, **kwargs: args)
    started = launcher.launch_server_process(mode="lan", public_host=TS_IP, listen_host=TS_IP, root=tmp_path, https=info)
    assert started[started.index("-HttpsName") + 1] == TS_NAME
    plain = launcher.launch_server_process(mode="lan", public_host=TS_IP, listen_host=TS_IP, root=tmp_path)
    assert "-HttpsName" not in plain


@pytest.mark.parametrize("change, note", [
    ({"status": {"BackendState": "Running", "TailscaleIPs": [TS_IP], "Self": {"DNSName": TS_NAME + "."},
                 "CertDomains": None}}, "chưa bật"),
    ({"status": {"BackendState": "Stopped", "TailscaleIPs": [TS_IP]}}, "chưa kết nối"),
    ({"status": {"BackendState": "Running", "TailscaleIPs": ["100.64.0.9"], "Self": {"DNSName": TS_NAME},
                 "CertDomains": [TS_NAME]}}, "không phải IP Tailscale"),
    ({"cert_rc": 1}, "rate limited"),
    ({"issue": "other.tailnet-1234.ts.net"}, "không hợp lệ"),
])
def test_lan_prep_falls_back_to_the_private_ca(fake_tailscale, tmp_path, change, note):
    import run_lan_server as lan

    fake_tailscale.update(change)
    info = lan.prepare_lan_environment(TS_IP, root=tmp_path, export_dir=None)
    assert info["browser_origin"] == info["origin"] and info["https_name"] is None
    assert note in info["https_note"]
    assert "-HttpsName" not in lan.build_run_app_ps_args(info)
    text = lan.https_text(info)
    assert info["https_note"] in text and info["phone_ca_sha256"] in text
    if "status" in change and change["status"].get("CertDomains") is None:
        assert [call[0] for call in fake_tailscale["calls"]] == ["status"]  # no certificate request


def test_lan_prep_skips_tailscale_when_off_or_not_a_tailscale_address(fake_tailscale, tmp_path):
    import run_lan_server as lan

    off = lan.prepare_lan_environment(TS_IP, root=tmp_path, export_dir=None, tailscale_https=False)
    lan_ip = lan.prepare_lan_environment("192.168.1.50", root=tmp_path, export_dir=None)
    assert fake_tailscale["calls"] == []
    assert off["https_note"] is None and lan_ip["browser_origin"] == lan_ip["origin"]


def test_pinned_dns_name_keeps_lan_cert_until_agents_migrate(fake_tailscale, tmp_path):
    import run_lan_server as lan

    old = lan.prepare_lan_environment(TS_NAME.upper(), root=tmp_path, export_dir=None)
    for _ in range(2):  # The SAN survives reissuance and subsequent restarts.
        current = lan.prepare_lan_environment(TS_IP, root=tmp_path, export_dir=None)
        assert current["pin"] == old["pin"] and TS_NAME in current["sans"]
        assert current["browser_origin"] == current["origin"] and current["https_name"] is None
        assert TS_NAME in current["https_note"] and "--agents-use-ip" in current["https_note"]
    assert [call[0] for call in fake_tailscale["calls"]] == ["status", "status"]
    migrated = lan.prepare_lan_environment(TS_IP, root=tmp_path, export_dir=None, agents_use_ip=True)
    assert migrated["browser_origin"] == TS_ORIGIN and migrated["pin"] == old["pin"]


def test_zip_and_prepare_only_do_not_request_public_certificate(fake_tailscale, tmp_path, monkeypatch, capsys):
    import run_lan_server as lan
    import start_openguardkids as launcher

    monkeypatch.setattr(lan, "ROOT", tmp_path)
    monkeypatch.setattr(lan, "configure_utf8_console", lambda: None)
    monkeypatch.setattr(launcher, "ensure_venv_python", lambda root: Path("python.exe"))
    monkeypatch.setattr(launcher.child_inst, "export_child_zip", lambda path, **kwargs: kwargs)
    run_cli = subprocess.run

    def run(args, **kwargs):
        if args[1] in ("status", "cert"):
            return run_cli(args, **kwargs)
        assert Path(args[1]).name == "run_lan_server.py"
        result = lan.main(args[2:])
        return subprocess.CompletedProcess(args, result, capsys.readouterr().out, "")

    monkeypatch.setattr(subprocess, "run", run)
    bundle = launcher.export_child_zip_package(root=tmp_path, lan_host=TS_IP, zip_path=tmp_path / "child.zip")
    assert bundle["origin"] == f"https://{TS_IP}:8443" and fake_tailscale["calls"] == []
    server = launcher.prepare_parent_lan_via_subprocess(TS_IP, root=tmp_path, export_dir=None, for_server=True)
    assert server["browser_origin"] == TS_ORIGIN and server["pin"] == bundle["pins"][0]
    assert [call[0] for call in fake_tailscale["calls"]] == ["status", "cert"]
