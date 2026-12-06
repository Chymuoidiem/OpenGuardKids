"""Start the installed agent from an administrator-owned absolute path."""

from pathlib import Path
import sys

root = Path(__file__).resolve().parent
if str(root) not in sys.path:
    sys.path.insert(0, str(root))

import _ogk_rust  # noqa: E402

_ogk_rust.cli_agent_bootstrap_main()
