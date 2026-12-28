"""Leaf certificate checks shared by the LAN launcher and the SNI reload path."""
from datetime import datetime, timedelta, timezone
import ipaddress
from pathlib import Path

from cryptography import x509


def cert_covers_sans(cert_path: Path, expected_sans: tuple[str, ...], *,
                     min_remaining: timedelta = timedelta(days=1)) -> bool:
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        now = datetime.now(timezone.utc)
        if now < cert.not_valid_before_utc or cert.not_valid_after_utc <= now + min_remaining:
            return False
        dns = {name.rstrip(".").lower() for name in san.get_values_for_type(x509.DNSName)}
        ips = set(san.get_values_for_type(x509.IPAddress))
    except (OSError, ValueError, x509.ExtensionNotFound, x509.DuplicateExtension):
        return False
    for value in expected_sans:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            if value.rstrip(".").lower() not in dns:
                return False
        else:
            if address not in ips:
                return False
    return True
