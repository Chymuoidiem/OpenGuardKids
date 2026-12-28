"""Runs IN the VM as SYSTEM with the OpenGuardKids service stopped. Drops the local pairing the same way the agent does when
its access is revoked (Agent._revoke_local), then pairs with a new code through Agent.enroll. Usage: repair_pair.py <code>"""
import json, os, sys
sys.stdout = sys.stderr = open(r"C:\lab\out\pair.txt", "w", encoding="utf-8", buffering=1)
from pathlib import Path
from threading import Event
sys.path.insert(0, r"C:\Program Files\OpenGuardKids")
from agent.runtime import Agent, TrayBridge  # noqa: E402
from agent.storage import DPAPI, Store  # noqa: E402
from agent.transport import Transport  # noqa: E402
path = Path(os.environ["ProgramData"]) / "OpenGuardKids"
cfg = json.loads((path / "config.json").read_text(encoding="utf-8"))
transport = Transport(cfg["origin"], cfg["pins"], path / "ca.pem" if (path / "ca.pem").is_file() else None)
agent = Agent(Store(path, DPAPI(), publish_removal_proof=True), transport, TrayBridge(), Event(), sid=cfg["sid"])
print("old device:", (agent.credentials or {}).get("device_id"))
agent._revoke_local()
agent.enroll(sys.argv[1])
print("new device:", (agent.credentials or {}).get("device_id"))
