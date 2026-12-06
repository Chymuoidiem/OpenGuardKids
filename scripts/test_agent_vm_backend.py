"""Run only against the real backend of an authorized Windows VM lab."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _ogk_rust  # noqa: E402


def check(condition, description):
    return _ogk_rust.cli_vm_check(condition, description)


def main():
    return _ogk_rust.cli_vm_main(sys.modules.get(__name__) or _ogk_rust.GlobalsView(globals()))


if __name__ == "__main__":
    main()
