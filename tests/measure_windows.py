"""Opt-in, local HTTPS/WSS measurements. Run with pytest tests/measure_windows.py -s.
No system DNS, trusted roots, service or desktop settings are changed.
"""
import csv
from dataclasses import replace
import os
from pathlib import Path
from threading import Event, Thread
import time

import pytest

from agent.runtime import Agent
from agent.transport import HTTPError, Transport
from conftest import PASSWORD, child, create_code, parent
from scripts.benchmark_m4 import ParentAPI, command_samples, policy_samples, wait_for
from test_f1 import balance, family, finish, issue, local_day, step, wallet  # noqa: F401
from test_windows_agent import live_bridge, store, tls_server  # noqa: F401


class MeteredTransport(Transport):
    def __init__(self, *args):
        super().__init__(*args)
        self.errors = []

    def http(self, method, path, **kwargs):
        try:
            return super().http(method, path, **kwargs)
        except HTTPError as exc:
            self.errors.append(f"{path.rsplit('/', 1)[-1]}={exc.status}")
            raise


@pytest.mark.parametrize("kind", ["unlock", "add_15_minutes", "policy"])
def test_latency(app, client, tmp_path, store, live_bridge, kind):
    app.state.clock = time.time
    parent(client)
    kid = child(client)["id"]
    code = create_code(client, kid)
    folder = Path(os.getenv("OGK_RESULTS", tmp_path))
    folder.mkdir(exist_ok=True, parents=True)
    with tls_server(app, tmp_path) as (origin, pin, ca):
        app.state.settings = replace(app.state.settings, extra_origins=(origin,))
        api = ParentAPI(origin, str(ca))
        api.login("parent.one", PASSWORD)
        transport = MeteredTransport(origin, [pin], ca)
        stop = Event()
        agent = Agent(store, transport, live_bridge, stop, windows_lock_available=False)
        agent.enroll(code)
        device = agent.credentials["device_id"]
        worker = Thread(target=agent.run, daemon=True)
        worker.start()
        try:
            assert wait_for(lambda: agent.ws_ready.is_set() and agent.snapshot is not None, 10)
            # The two setup writes and the first 28 samples must fit the parent budget (30/min).
            time.sleep(4)
            passed = 0
            with (folder / f"{kind}.csv").open("w", newline="", encoding="utf8") as output:
                writer = csv.writer(output)
                writer.writerow(["sample", "elapsed_ms", "result", "agent_http_errors"])
                for i in range(30):
                    start = time.monotonic()
                    pos = len(transport.errors)
                    if kind == "policy":
                        _, _, ms, applied = policy_samples(api, kid, device, 1, sleep=poll)[0]
                        status = "applied" if applied else "timeout"
                    else:
                        _, _, ms, status = command_samples(api, device, kind, 1, sleep=poll)[0]
                    row = [i + 1, ms, status, " ".join(transport.errors[pos:])]
                    writer.writerow(row)
                    output.flush()
                    print(kind, *row, flush=True)
                    passed += int(status == "applied" and ms != "" and ms < (60000 if kind == "policy" else 5000))
                    time.sleep(max(0, start + 2.1 - time.monotonic()))
            assert passed == 30
        finally:
            stop.set()
            worker.join(12)
            assert not worker.is_alive()


def poll(_):
    time.sleep(0.3)


def dns_worker(pipe, stop, upstream, directory, origin, pin, ca, code):
    """Run agent and DNS in a separate process to exclude the server and load generator."""
    from agent.dns_proxy import DNSListeners, DNSProxy, Resolver
    from agent.filter_policy import DomainFilter, load_catalog
    from agent.runtime import TrayBridge
    from agent.storage import DPAPI, Store

    bridge = TrayBridge()
    bridge.attach(9)
    bridge.receive(9, {"op": "pulse"})
    agent = Agent(Store(directory, DPAPI()), Transport(origin, [pin], ca), bridge, stop,
                  windows_lock_available=False)
    agent.domain_filter = DomainFilter(load_catalog())
    agent.enroll(code)
    agent._controls(heartbeat=True)
    proxy = DNSProxy(Resolver("127.0.0.1", upstream), agent.domain_decision,
                     agent.domain_blocked, agent.domain_queried)
    endpoint = DNSListeners(proxy, 0)
    worker = Thread(target=agent.run, daemon=True)
    worker.start()
    try:
        pipe.send(endpoint.port)
        while not stop.wait(0.25):
            bridge.receive(9, {"op": "pulse"})
            assert worker.is_alive() and agent.filter_context()
    finally:
        stop.set()
        worker.join(12)
        endpoint.close()
        pipe.close()


def test_dns_and_process(app, client, tmp_path):
    import multiprocessing as mp
    from concurrent.futures import ThreadPoolExecutor
    from agent.dns_proxy import DNSListeners
    from scripts.benchmark_m4 import dns_samples, process_samples, write
    from test_f2 import LabResolver

    app.state.clock = time.time
    parent(client)
    code = create_code(client, child(client)["id"])
    folder = Path(os.getenv("OGK_RESULTS", tmp_path))
    folder.mkdir(exist_ok=True, parents=True)
    lab = LabResolver()
    lab.answer = lab.handle
    upstream = DNSListeners(lab, 0)
    ctx = mp.get_context("spawn")
    stop = ctx.Event()
    rx, tx = ctx.Pipe(duplex=False)
    names = [f"lab{i}.khanacademy.org" for i in range(30)]

    def save_dns(label, rows):
        write(folder / f"dns-{label}.csv", ("sample", "name", "elapsed_ms", "rcode"),
              rows, [r[2] for r in rows], "ms")
        assert all(r[3] == "NOERROR" for r in rows)

    def sample(label):
        rows = process_samples(child_process.pid, 30, 1)
        write(folder / f"process-{label}.csv", ("sample", "timestamp", "cpu_percent", "rss_bytes"),
              rows, [r[2] for r in rows], "percent")

    try:
        with tls_server(app, tmp_path) as (origin, pin, ca):
            child_process = ctx.Process(target=dns_worker,
                args=(tx, stop, upstream.port, tmp_path, origin, pin, ca, code))
            child_process.start()
            tx.close()
            try:
                assert rx.poll(20)
                port = rx.recv()
                sample("idle")
                save_dns("direct", dns_samples("127.0.0.1", upstream.port, names, 30))
                save_dns("cold", dns_samples("127.0.0.1", port, names, 30))
                save_dns("warm", dns_samples("127.0.0.1", port, names, 30))
                assert len(lab.queries) == 60
                with ThreadPoolExecutor(1) as pool:
                    load = pool.submit(sample, "load")
                    rows = []
                    for i in range(30):
                        started = time.monotonic()
                        for j, name, ms, status in dns_samples("127.0.0.1", port, names, 30):
                            rows.append((30 * i + j, name, ms, status))
                        time.sleep(max(0, started + 1 - time.monotonic()))
                    load.result()
                    save_dns("load", rows)
            finally:
                stop.set()
                child_process.join(20)
                assert child_process.exitcode == 0
    finally:
        rx.close()
        tx.close()
        upstream.close()


def test_two_offline_counters(app, clock, family, tmp_path):
    """Two enrolled IDs, two local stores, 30 real seconds of concurrent synthetic activity."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    kid, devices, policy = family
    grants = [issue(app, dev, policy, clock(), seconds=30, mode="offline") for dev in devices]
    day = local_day(clock(), policy)
    assert balance(app, kid, day) == (0, 60, 120)
    ready = Barrier(2)

    def run(index):
        device, grant = devices[index], grants[index]
        directory = tmp_path / str(index)
        directory.mkdir()
        counter = wallet(directory, device, policy, grant)
        ready.wait(timeout=10)
        start = time.perf_counter()
        samples = []
        for tick in range(321):
            time.sleep(max(0, start + tick / 10 - time.perf_counter()))
            elapsed = time.perf_counter() - start
            view = step(counter, device, policy, clock() + elapsed, elapsed, online=False, disconnected=True)
            used = counter.data["leases"][grant["payload"]["id"]]["consumed"]
            samples.append((index, round(elapsed, 4), used, view["reason"] or "active"))
        return samples

    with ThreadPoolExecutor(2) as pool:
        records = list(pool.map(run, [0, 1]))
    folder = Path(os.getenv("OGK_RESULTS", tmp_path))
    folder.mkdir(exist_ok=True, parents=True)
    with (folder / "offline.csv").open("w", encoding="utf8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(["device", "elapsed_s", "charged_s", "state"])
        for samples in records:
            writer.writerows(samples)
    for dev, grant, samples in zip(devices, grants, records):
        assert samples[0][-1] == "active" and samples[-1][-1] == "quota"
        assert max(row[2] for row in samples) == samples[-1][2] == 30
        finish(app, dev, grant, clock() + 33, samples[-1][2])
    assert balance(app, kid, day) == (60, 0, 120)
