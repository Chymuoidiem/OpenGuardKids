import socket
import ssl
from threading import Thread
import time

import httpx2
import pytest
import trustme
import uvicorn

from server.app.serve import tls_config

from conftest import API, expect


def test_https_with_lab_ca_and_hostname_verification(app, tmp_path):
    ca = trustme.CA()
    certificate = ca.issue_cert("localhost")
    cert, key = tmp_path / "lab.pem", tmp_path / "lab.key"
    certificate.cert_chain_pems[0].write_to_path(cert)
    certificate.private_key_pem.write_to_path(key)
    trusted = ssl.create_default_context()
    ca.configure_trust(trusted)
    untrusted = ssl.create_default_context()
    trustme.CA().configure_trust(untrusted)

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        host, port = listener.getsockname()
        config = tls_config(app, host, port, cert, key)
        assert config.ssl.minimum_version == ssl.TLSVersion.TLSv1_2
        server = uvicorn.Server(config)
        worker = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 5
            while not server.started and worker.is_alive() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.started
            path = f"https://localhost:{port}" + API + "/auth/csrf"
            with httpx2.Client(verify=trusted, trust_env=False, timeout=3) as client:
                expect(client.get(path), 200)
                with pytest.raises(httpx2.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                    client.get(path.replace("localhost", "127.0.0.1"))
            with httpx2.Client(verify=untrusted, trust_env=False, timeout=3) as client:
                with pytest.raises(httpx2.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
                    client.get(path)
        finally:
            server.should_exit = True
            worker.join(timeout=5)
        assert not worker.is_alive()
