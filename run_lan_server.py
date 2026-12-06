"""Khởi chạy OpenGuard Kids Server ở chế độ LAN/VM để ghép đôi với máy trẻ khác."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import socket
import subprocess
import sys

from cryptography import x509
import trustme

from install_child_agent import (
    configure_utf8_console,
    encode_ps_command,
    export_child_bundle,
    nowin_creationflags,
    spki_pin_from_cert_file,
    utf8_subprocess_env,
    validate_origin,
)
import _ogk_rust

ROOT = Path(__file__).resolve().parent
DEFAULT_PORT = 8443
DEFAULT_EXPORT_DIR = ROOT / "OpenGuardKids-ChildInstaller"
DEFAULT_CA_NAME = "lan-ca.pem"
DEFAULT_CERT_NAME = "lan-cert.pem"
DEFAULT_KEY_NAME = "lan.key"
_SELF = sys.modules.get(__name__) or _ogk_rust.GlobalsView(globals())


def _is_virtual_or_vpn(name: str, ip_text: str) -> bool:
    return _ogk_rust.cli_lan_is_virtual_or_vpn(name, ip_text)


def detect_local_ipv4_candidates() -> list[dict[str, str]]:
    return _ogk_rust.cli_lan_detect_local_ipv4_candidates(_SELF)


def normalize_public_host(raw: str) -> str:
    return _ogk_rust.cli_lan_normalize_public_host(raw)


def build_lan_origin(public_host: str, port: int = DEFAULT_PORT) -> str:
    return _ogk_rust.cli_lan_build_lan_origin(_SELF, public_host, port)


def _san_key(value: str) -> str:
    return _ogk_rust.cli_lan_san_key(value)


def cert_covers_sans(cert_path: Path, expected_sans: tuple[str, ...]) -> bool:
    return _ogk_rust.cli_lan_cert_covers_sans(cert_path, list(expected_sans))


def ensure_lan_certificates(
    public_host: str,
    *,
    ca_path: Path,
    cert_path: Path,
    key_path: Path,
) -> dict[str, str]:
    return _ogk_rust.cli_lan_ensure_lan_certificates(
        _SELF,
        public_host,
        ca_path=ca_path,
        cert_path=cert_path,
        key_path=key_path,
    )


def prepare_lan_environment(
    public_host: str,
    *,
    port: int = DEFAULT_PORT,
    root: Path = ROOT,
    export_dir: Path | None = DEFAULT_EXPORT_DIR,
) -> dict:
    return _ogk_rust.cli_lan_prepare_lan_environment(
        _SELF,
        public_host,
        port=port,
        root=root,
        export_dir=export_dir,
    )


def build_run_app_ps_args(info: dict, *, root: Path = ROOT, no_browser: bool = False) -> list[str]:
    return _ogk_rust.cli_lan_build_run_app_ps_args(_SELF, info, root=root, no_browser=no_browser)


def firewall_hint_command(port: int = DEFAULT_PORT) -> str:
    return _ogk_rust.cli_lan_firewall_hint_command(port)


def _interactive_options() -> tuple[str, int, Path | None]:
    return _ogk_rust.cli_lan_interactive_options(_SELF)


def main(argv: list[str] | None = None) -> int:
    return _ogk_rust.cli_lan_main(_SELF, argv)


if __name__ == "__main__":
    raise SystemExit(main())
