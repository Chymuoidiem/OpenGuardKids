import os
import shutil
import subprocess
import sys
from pathlib import Path

from install_child_agent import configure_utf8_console, utf8_subprocess_env
import _ogk_rust

BASE_DIR = Path(__file__).resolve().parent
PS1_FILE = BASE_DIR / "run_app.ps1"
_SELF = sys.modules.get(__name__) or _ogk_rust.GlobalsView(globals())


def get_venv_python():
    return _ogk_rust.cli_rog_get_venv_python(_SELF)


def find_launcher_bat():
    return _ogk_rust.cli_rog_find_launcher_bat(_SELF)


def check_required_files():
    return _ogk_rust.cli_rog_check_required_files(_SELF)


def ensure_uv_command():
    return _ogk_rust.cli_rog_ensure_uv_command(_SELF)


def launch_via_scripts():
    return _ogk_rust.cli_rog_launch_via_scripts(_SELF)


def run_pytest_suite():
    return _ogk_rust.cli_rog_run_pytest_suite(_SELF)


def main():
    return _ogk_rust.cli_rog_main(_SELF)


if __name__ == "__main__":
    main()
