"""Opt-in synthetic lab probe: real clocks/DPAPI/HTTPS, NO Windows lock call.

Requires a disposable enrolled child on a loopback backend with a reserved
offline grant covering --seconds. The credentials file is a temporary enrollment
response, never a repository asset. This does not certify Windows Service E2E.
"""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _ogk_rust  # noqa: E402


def main():
    return _ogk_rust.cli_mf1_main(sys.modules.get(__name__) or _ogk_rust.GlobalsView(globals()))


if __name__ == "__main__":
    raise SystemExit(main())
