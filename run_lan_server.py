"""Khởi chạy OpenGuard Kids Server ở chế độ LAN/VM để ghép đôi với máy trẻ khác."""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
import trustme

from server.app.certificates import cert_covers_sans

from install_child_agent import (
    configure_utf8_console,
    encode_ps_command,
    export_child_bundle,
    nowin_creationflags,
    spki_pin_from_cert_file,
    utf8_subprocess_env,
    validate_origin,
)

ROOT = Path(__file__).resolve().parent
DEFAULT_PORT = 8443
DEFAULT_EXPORT_DIR = ROOT / "OpenGuardKids-ChildInstaller"
DEFAULT_CA_NAME = "lan-ca.pem"
DEFAULT_CERT_NAME = "lan-cert.pem"
DEFAULT_KEY_NAME = "lan.key"
PHONE_CA_NAME = "OpenGuardKids-CA.cer"
TAILSCALE_CERT_NAME = "tailscale-https-cert.pem"
TAILSCALE_KEY_NAME = "tailscale-https.key"
TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_HTTPS_OFF = ("HTTPS của Tailscale chưa bật cho mạng này. Điện thoại cần cài CA riêng, hoặc bật "
                       "Admin console → DNS → HTTPS Certificates rồi khởi động lại server. Xem docs/TAILSCALE.md.")
PIN_CHANGED_WARNING = ("[CẢNH BÁO] Bộ chứng chỉ cũ không có khóa CA nên đã được tạo lại. Máy Con đã ghép đôi "
                       "trước đây sẽ không kết nối được: hãy cài lại bằng gói Máy Con mới. Từ nay, đổi địa chỉ "
                       "máy chủ sẽ giữ nguyên SPKI pin.")


def _is_virtual_or_vpn(name: str, ip_text: str) -> bool:
    lowered = name.lower()
    if any(tag in lowered for tag in (
        "virtualbox", "vmware", "vethernet", "hyper-v", "wsl", "loopback",
        "vpn", "radmin", "hamachi", "zerotier", "tailscale", "wireguard", "tap-", "tun",
        # Commercial VPN adapters: a VM or a second PC on the LAN cannot reach these addresses.
        "nordlynx", "proton", "surfshark", "mullvad", "expressvpn", "windscribe", "cloudflare warp",
        "openvpn", "fortinet", "cisco anyconnect", "globalprotect",
    )):
        return True
    try:
        addr = ipaddress.ip_address(ip_text)
        return not addr.is_private
    except ValueError:
        return False


def detect_local_ipv4_candidates() -> list[dict[str, str]]:
    """Liệt kê các địa chỉ IPv4 LAN/VM đang hoạt động (chỉ đọc, không sửa cấu hình mạng)."""
    candidates: list[dict[str, str]] = []
    if sys.platform == "win32":
        script = (
            "$__ogkUtf8 = New-Object System.Text.UTF8Encoding($false); "
            "try { [Console]::OutputEncoding = $__ogkUtf8 } catch {}; "
            "$OutputEncoding = $__ogkUtf8; "
            "$up = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }; "
            "$aliases = @{}; foreach ($a in $up) { $aliases[$a.ifIndex] = $a.Name }; "
            "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
            "Where-Object { $aliases.ContainsKey($_.InterfaceIndex) -and "
            "$_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | "
            "ForEach-Object { [pscustomobject]@{ interface=$aliases[$_.InterfaceIndex]; ip=$_.IPAddress } } | "
            "ConvertTo-Json -Compress"
        )
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encode_ps_command(script)],
            env=utf8_subprocess_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=nowin_creationflags(),
        )
        if proc.returncode == 0 and proc.stdout.strip():
            try:
                parsed = json.loads(proc.stdout.strip())
                rows = parsed if isinstance(parsed, list) else [parsed]
                for row in rows:
                    ip = str(row.get("ip", "")).strip()
                    iface = str(row.get("interface", "")).strip() or "Network"
                    if ip:
                        candidates.append({"interface": iface, "ip": ip})
            except ValueError:
                pass
    if not candidates:
        seen: set[str] = set()
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip = info[4][0]
                if not ip.startswith(("127.", "169.254.")) and ip not in seen:
                    seen.add(ip)
                    candidates.append({"interface": "Host IPv4", "ip": ip})
        except OSError:
            pass
    candidates.sort(key=lambda item: (_is_virtual_or_vpn(item["interface"], item["ip"]), item["interface"].lower(), item["ip"]))
    deduped: list[dict[str, str]] = []
    seen_ips: set[str] = set()
    for item in candidates:
        if item["ip"] not in seen_ips:
            seen_ips.add(item["ip"])
            deduped.append(item)
    return deduped


def normalize_public_host(raw: str) -> str:
    """Kiểm tra và chuẩn hóa IP hoặc tên miền máy chủ mà máy trẻ sẽ kết nối tới."""
    host = raw.strip()
    if not host:
        raise ValueError("Hãy nhập IP LAN hoặc tên máy chủ (ví dụ: 192.168.1.15 hoặc ogk-lab.local).")
    if any(ch in host for ch in ("/", "\\", "?", "#", "@", " ")) or "://" in host:
        raise ValueError("Chỉ nhập IP hoặc tên máy chủ, không kèm https://, cổng hay đường dẫn.")
    try:
        addr = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        if ":" in host:
            raise ValueError("Tên máy chủ không được chứa dấu ':' (cổng cấu hình riêng).") from None
        if host in {"0.0.0.0"}:
            raise ValueError("Không thể dùng 0.0.0.0 làm địa chỉ kết nối cho máy trẻ.")
        return host.lower()
    if addr.is_unspecified:
        raise ValueError("Không thể dùng địa chỉ 0.0.0.0 / :: làm địa chỉ kết nối cho máy trẻ.")
    if getattr(addr, "scope_id", None):
        raise ValueError("Hãy dùng địa chỉ IPv6 không kèm mã giao diện hoặc nhập tên máy chủ.")
    return str(addr)


def build_lan_origin(public_host: str, port: int = DEFAULT_PORT) -> str:
    """Tạo HTTPS Origin chuẩn từ IP/hostname và cổng."""
    if not 1 <= int(port) <= 65535:
        raise ValueError("Cổng phải nằm trong khoảng 1–65535.")
    normalized = normalize_public_host(public_host)
    try:
        addr = ipaddress.ip_address(normalized)
        host_part = f"[{addr}]" if addr.version == 6 else str(addr)
    except ValueError:
        host_part = normalized
    origin = f"https://{host_part}" if int(port) == 443 else f"https://{host_part}:{int(port)}"
    return validate_origin(origin)


def ca_key_path_for(ca_path: Path) -> Path:
    """Private key of the LAN CA (lan-ca.pem -> lan-ca.key). Never exported to a child bundle."""
    return ca_path.with_suffix(".key")


def cert_sans(cert_path: Path) -> tuple[str, ...]:
    """DNS names and IP addresses of an existing certificate, or () if it cannot be read."""
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except Exception:
        return ()
    return tuple([name.lower() for name in san_ext.get_values_for_type(x509.DNSName)]
                 + [str(ip) for ip in san_ext.get_values_for_type(x509.IPAddress)])


def _san_entry(value: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(value))
    except ValueError:
        return x509.DNSName(value)


def reissue_leaf(ca_pem: bytes, ca_key_pem: bytes, leaf_key_pem: bytes, sans: tuple[str, ...]) -> bytes:
    """Sign a new server certificate for `sans` with the existing CA and the EXISTING server key.

    Paired children pin the server key (SPKI) and trust the CA, so both stay valid: adding an
    address (Tailscale, a new DHCP lease) does not break devices that were paired before."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    ca_cert = x509.load_pem_x509_certificate(ca_pem)
    ca_key = serialization.load_pem_private_key(ca_key_pem, password=None)
    leaf_key = serialization.load_pem_private_key(leaf_key_pem, password=None)
    if ca_cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != \
            ca_key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):
        raise ValueError("The CA key does not belong to the CA certificate.")
    rsa_key = isinstance(leaf_key, rsa.RSAPrivateKey)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids LAN")]))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2000, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(3000, 1, 1, tzinfo=timezone.utc))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.SubjectAlternativeName([_san_entry(item) for item in sans]), critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=rsa_key,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
                       critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _replace_file(path: Path, data: bytes) -> None:
    pending = path.with_name(path.name + ".pending")
    pending.write_bytes(data)
    pending.replace(path)


def ensure_lan_certificates(
    public_host: str,
    *,
    ca_path: Path,
    cert_path: Path,
    key_path: Path,
) -> dict:
    """Tái sử dụng hoặc cấp mới bộ chứng chỉ TLS có SAN cho localhost, 127.0.0.1 và public_host.

    Addresses already in the certificate are kept. When the CA key is available, a new address
    only adds a SAN: the server key, and so the SPKI pin of every paired child, stays the same.
    `pin_changed` is True only when an older trust chain had to be replaced (it had no CA key)."""
    normalized = normalize_public_host(public_host)
    required_sans = tuple(dict.fromkeys(("localhost", "127.0.0.1", normalized)))
    have_chain = ca_path.is_file() and cert_path.is_file() and key_path.is_file()
    if have_chain and cert_covers_sans(cert_path, required_sans):
        return {
            "pin": spki_pin_from_cert_file(cert_path),
            "reused": True,
            "pin_changed": False,
            "sans": tuple(dict.fromkeys(required_sans + cert_sans(cert_path))),
        }

    sans = tuple(dict.fromkeys(required_sans + (cert_sans(cert_path) if cert_path.is_file() else ())))
    try:
        old_pin = spki_pin_from_cert_file(cert_path) if have_chain else None
    except (OSError, ValueError):
        old_pin = None
    ca_key_path = ca_key_path_for(ca_path)
    if have_chain and ca_key_path.is_file():
        try:
            pem = reissue_leaf(ca_path.read_bytes(), ca_key_path.read_bytes(), key_path.read_bytes(), sans)
        except (OSError, ValueError, TypeError):
            pem = None
        if pem is not None:
            _replace_file(cert_path, pem)
            pin = spki_pin_from_cert_file(cert_path)
            return {"pin": pin, "reused": False, "pin_changed": pin != old_pin, "sans": sans}

    ca = trustme.CA()
    leaf = ca.issue_cert(*sans)
    for path in (ca_path, cert_path, key_path):
        path.parent.mkdir(parents=True, exist_ok=True)
    _replace_file(ca_key_path, ca.private_key_pem.bytes())
    _replace_file(ca_path, ca.cert_pem.bytes())
    _replace_file(key_path, leaf.private_key_pem.bytes())
    _replace_file(cert_path, leaf.cert_chain_pems[0].bytes())
    pin = spki_pin_from_cert_file(cert_path)
    return {"pin": pin, "reused": False, "pin_changed": old_pin is not None and pin != old_pin, "sans": sans}


def export_phone_ca(ca_path: Path) -> dict:
    """Write the public LAN CA as DER `OpenGuardKids-CA.cer` beside it, for phones and Windows browsers.

    Returns the file and the fingerprints a parent compares before trusting it: SHA-256 of the file
    (what `Get-FileHash` prints) and the Windows thumbprint (SHA-1). Only the CA certificate is
    exported, never a private key."""
    cert = x509.load_pem_x509_certificate(ca_path.read_bytes())
    der = cert.public_bytes(Encoding.DER)
    target = ca_path.with_name(PHONE_CA_NAME)
    if not target.is_file() or target.read_bytes() != der:
        _replace_file(target, der)
    return {
        "path": str(target),
        "sha256": cert.fingerprint(hashes.SHA256()).hex().upper(),
        "thumbprint": cert.fingerprint(hashes.SHA1()).hex().upper(),  # Windows thumbprint; display only
    }


def tailscale_exe() -> Path:
    return Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Tailscale" / "tailscale.exe"


def tailscale_https_certificate(address: str, cert_dir: Path, *, agents_use_ip: bool = False, run=None) -> dict:
    """Get a publicly trusted certificate for this PC's Tailscale name with `tailscale cert`.

    Works only when the tailnet has MagicDNS and HTTPS Certificates turned on; the name then
    appears in CertDomains. Returns {"name", "cert_path", "key_path"} or {"note": reason}. Never
    changes Tailscale settings. The child agent keeps the pinned LAN certificate on the IP origin."""
    run = run or subprocess.run
    exe = tailscale_exe()
    if not exe.is_file():
        return {"note": "Chưa tìm thấy Tailscale trên Máy Mẹ."}
    try:
        result = run([str(exe), "status", "--json", "--peers=false"], capture_output=True, timeout=10,
                     creationflags=nowin_creationflags(), check=True)
        status = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return {"note": "Không đọc được trạng thái Tailscale."}
    if not isinstance(status, dict) or status.get("BackendState") != "Running":
        return {"note": "Tailscale chưa kết nối."}
    if str(address) not in {str(ip) for ip in status.get("TailscaleIPs") or ()}:
        return {"note": f"{address} không phải IP Tailscale của máy này."}
    name = str((status.get("Self") or {}).get("DNSName") or "").rstrip(".").lower()
    domains = {str(domain).rstrip(".").lower() for domain in status.get("CertDomains") or ()}
    if not name or name not in domains:
        return {"note": TAILSCALE_HTTPS_OFF}
    # The LAN leaf retains previously advertised hosts. A pinned Agent using this
    # exact DNS name sends the same SNI as a browser, so protect it before issuance.
    if not agents_use_ip and any(host.rstrip(".") == name for host in cert_sans(cert_dir / DEFAULT_CERT_NAME)):
        return {"note": f"Giữ chứng chỉ LAN cho {name} để Máy Con đã ghép đôi không mất kết nối. "
                        "Chuyển các Máy Con dùng tên này sang IP trước khi dùng --agents-use-ip. "
                        "Xem docs/TAILSCALE.md."}
    cert_path, key_path = cert_dir / TAILSCALE_CERT_NAME, cert_dir / TAILSCALE_KEY_NAME
    cert_dir.mkdir(parents=True, exist_ok=True)
    command = [str(exe), "cert", "--cert-file", str(cert_path), "--key-file", str(key_path), name]
    try:
        done = run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
                   creationflags=nowin_creationflags())
    except (OSError, subprocess.SubprocessError) as exc:
        return {"note": f"Không lấy được chứng chỉ Tailscale: {exc}"}
    if done.returncode != 0:
        detail = (done.stderr or done.stdout or "").strip().splitlines()
        return {"note": "Không lấy được chứng chỉ Tailscale: " + (detail[-1] if detail else f"mã {done.returncode}")}
    if not cert_covers_sans(cert_path, (name,)):
        return {"note": f"Chứng chỉ Tailscale không hợp lệ cho {name}."}
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(cert_path), str(key_path))
    except (OSError, ssl.SSLError):
        return {"note": "Chứng chỉ và khóa Tailscale không khớp."}
    return {"name": name, "cert_path": str(cert_path), "key_path": str(key_path)}


def prepare_lan_environment(
    public_host: str,
    *,
    port: int = DEFAULT_PORT,
    root: Path = ROOT,
    export_dir: Path | None = DEFAULT_EXPORT_DIR,
    bind_ip: bool = False,
    tailscale_https: bool = True,
    agents_use_ip: bool = False,
) -> dict:
    """Chuẩn bị chứng chỉ đa SAN, SPKI pin và tùy chọn xuất gói cài đặt sạch cho máy trẻ.

    With a Tailscale IP and HTTPS enabled for the tailnet, browsers also get a publicly trusted
    certificate on the Tailscale name (`browser_origin`). Agents keep using `origin` and its pin."""
    origin = build_lan_origin(public_host, port)
    normalized = normalize_public_host(public_host)
    listen_host = "::" if ":" in normalized else "0.0.0.0"
    on_tailscale = False
    try:
        address = ipaddress.ip_address(normalized)
    except ValueError as exc:
        if bind_ip:
            raise ValueError("--bind-ip yêu cầu --host là địa chỉ IP của máy chủ.") from exc
    else:
        on_tailscale = address in TAILSCALE_NET
        # Keep private overlay traffic on its interface even for a pasted IP.
        if bind_ip or on_tailscale:
            listen_host = str(address)
    # Keep the original trust chain for installations made before data/ existed.
    names = (DEFAULT_CA_NAME, DEFAULT_CERT_NAME, DEFAULT_KEY_NAME)
    cert_dir = root if any((root / name).is_file() for name in names) else root / "data"
    ca_path, cert_path, key_path = (cert_dir / name for name in names)
    cert_info = ensure_lan_certificates(normalized, ca_path=ca_path, cert_path=cert_path, key_path=key_path)
    phone_ca = export_phone_ca(ca_path)
    https = {}
    if on_tailscale and tailscale_https:
        https = tailscale_https_certificate(normalized, cert_dir, agents_use_ip=agents_use_ip)

    bundle_info = None
    if export_dir is not None:
        bundle_info = export_child_bundle(
            export_dir,
            origin=origin,
            pins=[cert_info["pin"]],
            ca_pem=ca_path,
            cert_pem=cert_path,
            source_root=ROOT,
            overwrite=True,
        )

    return {
        "origin": origin,
        "public_host": normalized,
        "listen_host": listen_host,
        "port": int(port),
        "pin": cert_info["pin"],
        "reused_cert": cert_info["reused"],
        "pin_changed": cert_info["pin_changed"],
        "sans": list(cert_info["sans"]),
        "ca_path": str(ca_path),
        "cert_path": str(cert_path),
        "key_path": str(key_path),
        "phone_ca_path": phone_ca["path"],
        "phone_ca_sha256": phone_ca["sha256"],
        "phone_ca_thumbprint": phone_ca["thumbprint"],
        "browser_origin": build_lan_origin(https["name"], port) if https.get("name") else origin,
        "https_name": https.get("name"),
        "https_cert_path": https.get("cert_path"),
        "https_key_path": https.get("key_path"),
        "https_note": https.get("note"),
        "export_dir": bundle_info["destination"] if bundle_info else None,
        "bundle_files": bundle_info["files"] if bundle_info else 0,
    }


def build_run_app_ps_args(info: dict, *, root: Path = ROOT, no_browser: bool = False) -> list[str]:
    """Tạo tham số chạy run_app.ps1 ở chế độ LAN/VM."""
    ps_script = root / "run_app.ps1"
    args = [
        "powershell.exe",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(ps_script),
        "-ListenHost",
        info["listen_host"],
        "-Port",
        str(info["port"]),
        "-PublicHost",
        info["public_host"],
        "-CertFile",
        info["cert_path"],
        "-KeyFilePem",
        info["key_path"],
        "-CaFile",
        info["ca_path"],
        "-SkipCertGen",
    ]
    if info.get("https_name"):
        args += ["-HttpsName", info["https_name"], "-HttpsCert", info["https_cert_path"],
                 "-HttpsKey", info["https_key_path"]]
    if no_browser:
        args.append("-NoBrowser")
    return args


def phone_ca_text(info: dict) -> str:
    """Console/launcher lines telling the parent which file to put on the phone and how to check it."""
    return (f"CA cho điện thoại: {info['phone_ca_path']}\n"
            f"  SHA-256   : {info['phone_ca_sha256']}\n"
            f"  Thumbprint: {info['phone_ca_thumbprint']}\n"
            " -> Chỉ cài tệp này (không phải lan-cert.pem hay tệp .key) trên điện thoại/trình duyệt mở dashboard, "
            "và đối chiếu SHA-256 trước khi cài. Xem docs/TAILSCALE.md.")


def https_text(info: dict) -> str:
    """How phones and browsers reach the dashboard: Tailscale HTTPS name, or the private CA."""
    if info.get("https_name"):
        return (f"HTTPS Tailscale: {info['browser_origin']} (chứng chỉ Let's Encrypt, điện thoại không cần cài CA)\n"
                f"Máy Con vẫn kết nối {info['origin']} bằng CA riêng và SPKI pin.")
    text = phone_ca_text(info)
    return f"{info['https_note']}\n{text}" if info.get("https_note") else text


def firewall_hint_command(port: int = DEFAULT_PORT) -> str:
    return (
        f"New-NetFirewallRule -DisplayName 'OpenGuard Kids Lab HTTPS ({int(port)})' "
        f"-Direction Inbound -Protocol TCP -LocalPort {int(port)} -Profile Domain,Private -RemoteAddress LocalSubnet -Action Allow"
    )


def _interactive_options() -> tuple[str, int, Path | None]:
    candidates = detect_local_ipv4_candidates()
    print("\n====================================================")
    print("   OPENGUARD KIDS - KHOI CHAY SERVER QUA LAN / VM   ")
    print("====================================================")
    if candidates:
        print("Các địa chỉ IPv4 phát hiện được trên máy chủ:")
        for idx, item in enumerate(candidates, start=1):
            print(f"  {idx}. {item['ip']}  ({item['interface']})")
        default_host = candidates[0]["ip"]
        prompt = f"Chọn số thứ tự (1-{len(candidates)}) hoặc nhập IP/tên máy chủ [{default_host}]: "
    else:
        default_host = "ogk-lab.local"
        prompt = f"Nhập IP LAN hoặc tên máy chủ (VD 192.168.1.15 / ogk-lab.local) [{default_host}]: "

    while True:
        raw = input(prompt).strip()
        if not raw:
            chosen_raw = default_host
        elif raw.isdigit() and 1 <= int(raw) <= len(candidates):
            chosen_raw = candidates[int(raw) - 1]["ip"]
        else:
            chosen_raw = raw
        try:
            public_host = normalize_public_host(chosen_raw)
            break
        except ValueError as exc:
            print(f"[LOI] {exc}")

    while True:
        port_raw = input(f"Cổng HTTPS [{DEFAULT_PORT}]: ").strip()
        port_val = int(port_raw) if port_raw.isdigit() else (DEFAULT_PORT if not port_raw else -1)
        try:
            build_lan_origin(public_host, port_val)
            break
        except ValueError as exc:
            print(f"[LOI] {exc}")

    export_ans = input(f"Xuất/cập nhật gói cài đặt sạch cho máy trẻ tại '{DEFAULT_EXPORT_DIR.name}'? [Y/n]: ").strip().lower()
    export_dir = None if export_ans in {"n", "no", "k", "khong"} else DEFAULT_EXPORT_DIR
    return public_host, port_val, export_dir


def main(argv: list[str] | None = None) -> int:
    configure_utf8_console()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", help="IP LAN hoặc tên máy chủ để máy trẻ kết nối (VD 192.168.1.15).")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Cổng HTTPS (mặc định 8443).")
    parser.add_argument("--export-dir", help="Thư mục đích chứa gói cài đặt sạch cho máy trẻ.")
    parser.add_argument("--no-export", action="store_true", help="Không xuất gói cài đặt cho máy trẻ.")
    parser.add_argument("--bind-ip", action="store_true", help="Chỉ nghe trên địa chỉ IP đã chọn, ví dụ IP Tailscale.")
    preparation = parser.add_mutually_exclusive_group()
    preparation.add_argument("--prepare-only", action="store_true", help="Chỉ chuẩn bị CA riêng và gói Máy Con.")
    preparation.add_argument("--prepare-for-server", action="store_true",
                             help="Chuẩn bị cả HTTPS dashboard cho launcher rồi xuất JSON.")
    parser.add_argument("--agents-use-ip", action="store_true",
                        help="Xác nhận mọi Máy Con dùng tên Tailscale cũ đã chuyển sang IP.")
    parser.add_argument("--no-browser", action="store_true", help="Không tự mở trình duyệt trên máy chủ.")
    parser.add_argument("--no-tailscale-https", action="store_true",
                        help="Không dùng chứng chỉ HTTPS của Tailscale cho trình duyệt, chỉ dùng CA riêng.")
    args = parser.parse_args(argv)

    if args.host:
        public_host = args.host
        port = args.port
        export_dir = None if args.no_export else (Path(args.export_dir) if args.export_dir else DEFAULT_EXPORT_DIR)
    else:
        public_host, port, export_dir = _interactive_options()
        if args.no_export:
            export_dir = None
        elif args.export_dir:
            export_dir = Path(args.export_dir)

    try:
        info = prepare_lan_environment(public_host, port=port, root=ROOT, export_dir=export_dir, bind_ip=args.bind_ip,
                                       tailscale_https=not (args.no_tailscale_https or args.prepare_only),
                                       agents_use_ip=args.agents_use_ip)
    except ValueError as exc:
        parser.error(str(exc))

    if args.prepare_only or args.prepare_for_server:
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0

    print("\n----------------------------------------------------")
    print(f"Dashboard URL : {info['browser_origin']}")
    print(f"SPKI Pin      : {info['pin']}")
    print(f"Chứng chỉ CA  : {info['ca_path']}")
    print(https_text(info))
    if info["pin_changed"]:
        print(PIN_CHANGED_WARNING)
    if info["export_dir"]:
        print(f"Gói máy trẻ   : {info['export_dir']} ({info['bundle_files']} tệp)")
        print(" -> Hãy chép thư mục này sang máy trẻ (hoặc VM), rồi chạy 'install_child_agent.bat'.")
    print("\n[Lưu ý Firewall]")
    print("Chương trình KHÔNG tự thay đổi Windows Firewall của bạn.")
    if info["listen_host"] == info["public_host"]:
        print(f"Chỉ lắng nghe trên {info['listen_host']}. Kiểm tra quyền truy cập từ các thiết bị được phép.")
    else:
        print(f"Nếu máy trẻ không kết nối được tới cổng {info['port']}, mở PowerShell (Admin) trên máy chủ và chạy:")
        print(f"  {firewall_hint_command(info['port'])}")
    print("----------------------------------------------------\n")

    cmd = build_run_app_ps_args(info, root=ROOT, no_browser=args.no_browser)
    completed = subprocess.run(cmd, cwd=str(ROOT), env=utf8_subprocess_env())
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
