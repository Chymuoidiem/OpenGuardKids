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

from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _ogk_rust  # noqa: E402

BENCHMARK_DOMAIN = "ogk-benchmark.invalid"
MIN_SAMPLES = 30
_SELF = sys.modules.get(__name__) or _ogk_rust.GlobalsView(globals())


def percentile(values, fraction):
    return _ogk_rust.cli_bm_percentile(values, fraction)


def summary(values):
    return _ogk_rust.cli_bm_summary(values)


def write(path, header, rows, values, unit):
    return _ogk_rust.cli_bm_write(path, header, rows, values, unit)


def dns_samples(server, port, names, samples, *, tcp=False, timeout=3.0, clock=time.perf_counter):
    return _ogk_rust.cli_bm_dns_samples(server, port, list(names), samples, tcp=tcp, timeout=timeout, clock=clock)


def process_samples(pid, samples, interval, *, sleep=time.sleep):
    return _ogk_rust.cli_bm_process_samples(pid, samples, interval, sleep=sleep)


def service_pid(name):
    return _ogk_rust.cli_bm_service_pid(name)


class ParentAPI:
    def __init__(self, origin, ca_file):
        _ogk_rust.cli_bm_client_init(self, origin, ca_file)

    def __call__(self, method, path, body=None, headers=None):
        return _ogk_rust.cli_bm_client_call(self, method, path, body, headers)

    def login(self, login, password, otp=None):
        return _ogk_rust.cli_bm_client_login(self, login, password, otp)


def wait_for(predicate, timeout, *, clock=time.monotonic, sleep=time.sleep, poll=0.1):
    return _ogk_rust.cli_bm_wait_for(predicate, timeout, clock=clock, sleep=sleep, poll=poll)


def policy_samples(api, child, device, samples, *, timeout=120, clock=time.monotonic, sleep=time.sleep):
    return _ogk_rust.cli_bm_policy_samples(api, child, device, samples, timeout=timeout, clock=clock, sleep=sleep)


def command_samples(api, device, kind, samples, *, timeout=30, clock=time.monotonic, sleep=time.sleep):
    return _ogk_rust.cli_bm_command_samples(api, device, kind, samples, timeout=timeout, clock=clock, sleep=sleep)


def main(argv=None):
    return _ogk_rust.cli_bm_main(_SELF, argv)


if __name__ == "__main__":
    raise SystemExit(main())
