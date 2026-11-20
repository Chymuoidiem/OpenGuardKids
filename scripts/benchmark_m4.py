"""M4 evidence collector: raw samples only, never synthesized numbers.

Every mode writes one CSV row per sample plus a summary line (n, p50, p95, max).
Run it inside the authorized lab: DNS and process modes on the child VM, policy and
command modes from the parent side against a paired lab device.

  python scripts/benchmark_m4.py dns --server 127.0.0.1 --names names.txt --samples 30 --out dns-agent.csv
  python scripts/benchmark_m4.py dns --server <upstream-ip> --names names.txt --samples 30 --out dns-direct.csv
  python scripts/benchmark_m4.py process --service OpenGuardKids --samples 60 --interval 1 --out cpu-ram.csv
  python scripts/benchmark_m4.py policy --origin https://lab:8443 --ca lab-ca.pem --login demo.parent \
      --child <child-id> --device <device-id> --samples 30 --out policy.csv
  python scripts/benchmark_m4.py command --kind unlock ... --samples 30 --out command.csv

Policy mode toggles an allow rule for the reserved name ogk-benchmark.invalid, which never
resolves, so measurement does not change what the child can use. Command mode with
`unlock` grants a 15-minute override on each sample; use it only in the lab.
"""
import argparse
import csv
from getpass import getpass
import http.cookiejar
import json
import math
from pathlib import Path
import ssl
import sys
import time
import urllib.error
import urllib.request
from uuid import uuid4

BENCHMARK_DOMAIN = "ogk-benchmark.invalid"
MIN_SAMPLES = 30


def percentile(values, fraction):
    """Nearest-rank percentile, so every reported value is an observed sample."""
    ordered = sorted(values)
    if not ordered:
        raise ValueError("No samples")
    return ordered[max(0, math.ceil(fraction * len(ordered)) - 1)]


def summary(values):
    return {"n": len(values), "p50": percentile(values, 0.5), "p95": percentile(values, 0.95),
            "max": max(values)}


def write(path, header, rows, values, unit):
    with open(path, "w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(header)
        writer.writerows(rows)
    result = {**summary(values), "unit": unit, "raw": str(path)}
    print(json.dumps(result, ensure_ascii=True))
    if len(values) < MIN_SAMPLES:
        print(f"WARNING: fewer than {MIN_SAMPLES} samples; M4 requires at least {MIN_SAMPLES}.", file=sys.stderr)
    return result


def dns_samples(server, port, names, samples, *, tcp=False, timeout=3.0, clock=time.perf_counter):
    import dns.message
    import dns.query
    import dns.rcode

    rows = []
    for index in range(samples):
        name = names[index % len(names)]
        query = dns.message.make_query(name, "A")
        started = clock()
        try:
            response = (dns.query.tcp if tcp else dns.query.udp)(query, server, port=port, timeout=timeout)
            outcome = dns.rcode.to_text(response.rcode())
        except Exception as exc:  # timeouts are measurements too; record them, do not drop them
            outcome = type(exc).__name__
        rows.append((index, name, round((clock() - started) * 1000, 3), outcome))
    return rows


def process_samples(pid, samples, interval, *, sleep=time.sleep):
    import psutil

    process = psutil.Process(pid)
    process.cpu_percent(None)
    rows = []
    for index in range(samples):
        sleep(interval)
        with process.oneshot():
            rows.append((index, time.time(), process.cpu_percent(None), process.memory_info().rss))
    return rows


def service_pid(name):
    import win32service

    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        service = win32service.OpenService(manager, name, win32service.SERVICE_QUERY_STATUS)
        try:
            return win32service.QueryServiceStatusEx(service)["ProcessId"]
        finally:
            win32service.CloseServiceHandle(service)
    finally:
        win32service.CloseServiceHandle(manager)


class ParentAPI:
    """Minimal browser-equivalent client: cookie session, Origin and CSRF header."""

    def __init__(self, origin, ca_file):
        context = ssl.create_default_context(cafile=ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.origin, self.csrf = origin, ""
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def __call__(self, method, path, body=None, headers=None):
        request = urllib.request.Request(self.origin + "/api/v1" + path, method=method,
                                         data=None if body is None else json.dumps(body).encode())
        for key, value in {"Content-Type": "application/json", "Origin": self.origin,
                           "X-CSRF-Token": self.csrf, **(headers or {})}.items():
            request.add_header(key, value)
        try:
            with self.opener.open(request, timeout=10) as response:
                raw = response.read()
                return response.status, json.loads(raw) if raw else None, dict(response.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, None, dict(exc.headers)

    def login(self, login, password, otp=None):
        self.csrf = self("GET", "/auth/csrf")[1]["csrf_token"]
        body = {"login": login, "password": password, **({"otp": otp} if otp else {})}
        status, data, _ = self("POST", "/auth/login", body)
        if status != 200:
            raise SystemExit("Parent login failed")
        self.csrf = data["csrf_token"]


def wait_for(predicate, timeout, *, clock=time.monotonic, sleep=time.sleep, poll=0.1):
    deadline = clock() + timeout
    while clock() < deadline:
        if predicate():
            return True
        sleep(poll)
    return False


def policy_samples(api, child, device, samples, *, timeout=120, clock=time.monotonic, sleep=time.sleep):
    rows = []
    for index in range(samples):
        status, current, headers = api("GET", "/policy/" + child)
        if status != 200:
            raise SystemExit(f"Cannot read policy ({status})")
        draft = {key: current["payload"][key] for key in (
            "timezone", "quota", "schedule", "application_rules", "domain_rules", "group_budgets",
            "safesearch", "warnings", "default_unknown_domain_action") if key in current["payload"]}
        if "f2" in current["payload"]:
            draft["f2"] = current["payload"]["f2"]
        for kind in ("application_rules", "domain_rules"):
            draft[kind] = [{k: v for k, v in rule.items() if k != "actor"} for rule in draft[kind]]
        rules = [rule for rule in draft["domain_rules"] if rule["domain"] != BENCHMARK_DOMAIN]
        if len(rules) == len(draft["domain_rules"]):
            rules.append({"id": str(uuid4()), "domain": BENCHMARK_DOMAIN, "include_subdomains": False,
                          "action": "allow", "category": "uncategorized", "reason": None})
        draft["domain_rules"] = rules
        started = clock()
        status, saved, _ = api("PUT", "/policy/" + child, draft,
                               {"If-Match": headers.get("ETag") or headers.get("etag"),
                                "Idempotency-Key": str(uuid4())})
        if status != 200:
            raise SystemExit(f"Policy save failed ({status})")
        version = saved["version"]
        applied = wait_for(lambda: (api("GET", "/devices/" + device)[1] or {}).get(
            "current_policy_version", 0) >= version, timeout, clock=clock, sleep=sleep)
        rows.append((index, version, round((clock() - started) * 1000, 1) if applied else "", applied))
    return rows


def command_samples(api, device, kind, samples, *, timeout=30, clock=time.monotonic, sleep=time.sleep):
    rows = []
    for index in range(samples):
        started = clock()
        status, command, _ = api("POST", "/commands", {"operation_id": str(uuid4()), "device_id": device,
                                                        "kind": kind, "ttl_seconds": 60})
        if status != 201:
            raise SystemExit(f"Command failed ({status})")
        state = {}
        applied = wait_for(lambda: state.update(api("GET", "/commands/" + command["id"])[1] or {})
                           or state.get("status") in ("applied", "failed", "expired"),
                           timeout, clock=clock, sleep=sleep)
        rows.append((index, command["id"], round((clock() - started) * 1000, 1) if applied else "",
                     state.get("status", "pending")))
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("mode", choices=("dns", "process", "policy", "command"))
    parser.add_argument("--samples", type=int, default=MIN_SAMPLES)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--tcp", action="store_true")
    parser.add_argument("--names", type=Path, help="One safe lab domain per line")
    parser.add_argument("--service", default="OpenGuardKids")
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--origin")
    parser.add_argument("--ca")
    parser.add_argument("--login")
    parser.add_argument("--child")
    parser.add_argument("--device")
    parser.add_argument("--kind", choices=("unlock", "lock_now", "add_15_minutes"), default="unlock")
    args = parser.parse_args(argv)
    if args.mode == "dns":
        names = [line.strip() for line in args.names.read_text(encoding="utf-8").splitlines() if line.strip()]
        rows = dns_samples(args.server, args.port, names, args.samples, tcp=args.tcp)
        ok = [row[2] for row in rows if row[3] in ("NOERROR", "NXDOMAIN")]
        return write(args.out, ("sample", "name", "latency_ms", "outcome"), rows, ok or [math.inf], "ms")
    if args.mode == "process":
        rows = process_samples(service_pid(args.service), args.samples, args.interval)
        write(args.out.with_suffix(".rss.csv"), ("sample", "unix_time", "cpu_percent", "rss_bytes"), rows,
              [row[3] / 2**20 for row in rows], "MiB")
        return write(args.out, ("sample", "unix_time", "cpu_percent", "rss_bytes"), rows,
                     [row[2] for row in rows], "cpu_percent")
    api = ParentAPI(args.origin, args.ca)
    api.login(args.login, getpass("Parent password: "), input("TOTP (blank if disabled): ").strip() or None)
    if args.mode == "policy":
        rows = policy_samples(api, args.child, args.device, args.samples)
        header = ("sample", "version", "latency_ms", "applied")
    else:
        rows = command_samples(api, args.device, args.kind, args.samples)
        header = ("sample", "command_id", "latency_ms", "status")
    values = [row[2] for row in rows if row[2] != ""]
    return write(args.out, header, rows, values or [math.inf], "ms")


if __name__ == "__main__":
    main()
