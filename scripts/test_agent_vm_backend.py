"""Run only against the real backend of an authorized Windows VM lab."""
import argparse
from getpass import getpass
from pathlib import Path
import sys
import time
from uuid import UUID, uuid4

import httpx2

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent.transport import API, Transport
from server.app.security import CSRF_COOKIE


def check(condition, description):
    if not condition:
        raise SystemExit("FAIL: " + description)
    print("PASS: " + description)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorized-vm", action="store_true", required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--ca")
    parser.add_argument("--pin", action="append", required=True)
    parser.add_argument("--login", required=True)
    parser.add_argument("--device-id", type=UUID)
    parser.add_argument("--otp", action="store_true")
    parser.add_argument("--mode", choices=("devices", "status", "heartbeat", "lock", "unlock", "pair-code", "expect-no-tray"),
                        required=True)
    parser.add_argument("--child-id", type=UUID)
    args = parser.parse_args()
    if args.mode not in ("pair-code", "devices") and args.device_id is None:
        parser.error("--device-id is required for this mode")
    if args.mode == "pair-code" and args.child_id is None:
        parser.error("--child-id is required for pair-code")

    tls = Transport(args.origin, args.pin, args.ca).tls
    with httpx2.Client(base_url=args.origin, verify=tls, trust_env=False, timeout=5) as client:
        def api(method, path, data=None):
            options = {}
            if method != "GET":
                options["headers"] = {"Origin": args.origin, "X-CSRF-Token": client.cookies.get(CSRF_COOKIE, "")}
                options["json"] = data
            reply = client.request(method, API + path, **options)
            reply.raise_for_status()
            return reply.json()

        api("GET", "/auth/csrf")
        login = {"login": args.login, "password": getpass("Lab parent password: ")}
        if args.otp:
            login["otp"] = getpass("TOTP: ")
        api("POST", "/auth/login", login)
        if args.mode == "pair-code":
            print(api("POST", "/enroll/create",
                      {"child_id": str(args.child_id), "consent_version": "privacy-v1"})["code"])
            return
        if args.mode == "devices":
            print(api("GET", "/devices"))
            return
        device = str(args.device_id)
        status_path = f"/devices/{device}/agent-status"
        if args.mode in ("status", "expect-no-tray"):
            report = api("GET", status_path)
            print(report)
            if args.mode == "expect-no-tray":
                identity = ("boot_id", "sequence", "last_heartbeat")
                deadline = time.monotonic() + 75
                while time.monotonic() < deadline:
                    time.sleep(5)
                    current = api("GET", status_path)
                    if any(current[field] != report[field] for field in identity):
                        check(False, "The device sent a heartbeat after the tray became unavailable")
                check(True, "No further heartbeat for 75 seconds. Verify SCM is stopped on the VM.")
            return
        if args.mode == "heartbeat":
            first = api("GET", status_path)
            deadline = time.monotonic() + 75
            while time.monotonic() < deadline:
                report = api("GET", status_path)
                if report["sequence"] > first["sequence"] and report["boot_id"] == first["boot_id"]:
                    interval = report["last_heartbeat"] - report["previous_heartbeat"]
                    check(58 <= interval <= 62, f"Heartbeat interval: {interval} s")
                    check(report["tray_present"], "Heartbeat sees the authenticated tray")
                    check(report["quota_used_sec"] is not None, "Heartbeat reports this device's used quota")
                    return
                time.sleep(1)
            raise SystemExit("FAIL: no consecutive heartbeat in 75 s")

        if input(f"Type VM to send {args.mode} to device {device}: ") != "VM":
            raise SystemExit("No command sent.")
        kind = "lock_now" if args.mode == "lock" else "unlock"
        start = time.monotonic()
        command = api("POST", "/commands", {"operation_id": str(uuid4()), "device_id": device,
                                            "kind": kind, "ttl_seconds": 60})
        for _ in range(35):
            item = api("GET", "/commands/" + command["id"])
            if item["status"] in ("applied", "failed", "expired"):
                seconds = time.monotonic() - start
                check(item["status"] == "applied", f"Agent acknowledged {kind}")
                check(seconds < 5, f"Parent request to agent ACK: {seconds:.2f} s")
                print("MANUAL: observe the Windows console and record the result.")
                return
            time.sleep(0.2)
        raise SystemExit("FAIL: command did not reach a terminal state")


if __name__ == "__main__":
    main()
