"""Opt-in synthetic lab probe: real clocks/DPAPI/HTTPS, NO Windows lock call.

Requires a disposable enrolled child on a loopback backend with a reserved
offline grant covering --seconds. The credentials file is a temporary enrollment
response, never a repository asset. This does not certify Windows Service E2E.
"""
import argparse
from contextlib import nullcontext
import json
from pathlib import Path
import sys
from threading import Event, Thread
import time
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent.activity_windows import awake_clock, elapsed_clock
from agent.runtime import Agent, TrayBridge
from agent.storage import DPAPI, Store
from agent.transport import Transport


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--origin', required=True)
    parser.add_argument('--pin', required=True)
    parser.add_argument('--ca', type=Path, required=True)
    parser.add_argument('--credentials', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--seconds', type=int, default=180)
    args = parser.parse_args()
    if urlsplit(args.origin).hostname not in {'127.0.0.1', 'localhost', '::1'} or not 1 <= args.seconds <= 3600:
        parser.error('Use a disposable loopback lab and 1..3600 seconds only.')
    token = json.loads(args.credentials.read_text(encoding='utf-8-sig'))
    stop = Event()
    bridge = TrayBridge()
    bridge.attach(9)  # synthetic session; no pipe, SCM or desktop action
    bridge.receive(9, {'op':'pulse','activity':{'pid':1,'idle_sec':0}})

    class Activity:
        def sample(self, *_):
            return {'app':'study.exe','idle_sec':0,'awake_mono':awake_clock()}

    wallet=args.output.with_suffix('.wallet')
    wallet.mkdir(parents=True,exist_ok=True)
    # Keep the encrypted wallet even on failure: a probe must not discard
    # unreported consumption and then spend the same reservation on retry.
    with nullcontext(wallet) as folder:
        agent = Agent(Store(Path(folder), DPAPI()), Transport(args.origin,[args.pin],args.ca),
                      bridge,stop,clock=elapsed_clock,activity=Activity())
        key = token['policy_key']
        agent._save(credentials=token,active_key=key['key_id'],keys={key['key_id']:key['key']})
        agent.access_deadline=elapsed_clock()+840
        agent._controls(heartbeat=True)
        agent.sync_quota()
        grants=[r for r in agent.counter.data['leases'].values() if r['grant']['mode']=='offline']
        if sum(r['grant']['seconds']-r['consumed'] for r in grants) != args.seconds:
            raise ValueError('Reserve exactly the probe duration for this fresh lab device first.')
        warning_at=None
        started=time.perf_counter()
        worker=Thread(target=agent.quota_loop)
        worker.start()
        try:
            while time.perf_counter()-started < args.seconds+10:
                if not worker.is_alive():
                    raise RuntimeError('Counter stopped; encrypted wallet retained for reconciliation.')
                bridge.receive(9, {'op':'pulse','activity':{'pid':1,'idle_sec':0}})
                elapsed=time.perf_counter()-started
                if warning_at is None and 'Còn 1 phút' in agent.quota_notice:
                    warning_at=elapsed
                if bridge.quota_action:
                    break
                stop.wait(.01)
            dispatch=time.perf_counter()-started if bridge.quota_action else None
        finally:
            stop.set()
            worker.join(5)
        agent.counter.reconcile(agent._api,token,agent.state['keys'],agent.now(),agent.policy)
        balances=agent._api('GET','/quota/'+token['child_id'])['pools']['common']
        result={'duration_sec':args.seconds,'dispatch_elapsed_sec':dispatch,
                'one_minute_warning_elapsed_sec':warning_at,'account':balances,
                'measurement_clock':'time.perf_counter / QPC',
                'active_clock':'QueryUnbiasedInterruptTimePrecise',
                'activity':'synthetic; real timer, DPAPI, SQLite and pinned HTTPS',
                'windows_lock_called':False,'windows_e2e':'NOT TESTED'}
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
        print(json.dumps(result,ensure_ascii=True))
        return 0 if dispatch is not None and balances['consumed']==args.seconds else 1


if __name__=='__main__':
    raise SystemExit(main())
