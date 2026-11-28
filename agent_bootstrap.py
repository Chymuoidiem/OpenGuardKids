"""Start the installed agent from an administrator-owned absolute path."""
from pathlib import Path
import sys
import site

root = Path(__file__).resolve().parent
site.addsitedir(str(root / '.venv' / 'Lib' / 'site-packages'))
sys.path.insert(0, str(root))

if __name__ == "__main__":
    if sys.argv[1:] == ["service"]:
        from agent.windows_service import start

        start()
    elif len(sys.argv) == 4 and sys.argv[1] == "tray":
        from agent.tray import start

        start(int(sys.argv[2]), bytes.fromhex(sys.argv[3]))
    elif sys.argv[1:] == ["authorize-uninstall"]:
        from agent.uninstall import authorize

        authorize()
    elif sys.argv[1:] == ["warmup"]:
        # Run by the installer before the service exists: the first start must reach the SCM
        # within 30 s, so compile and antivirus-scan everything the service and tray import now.
        import servicemanager  # noqa: F401
        import agent.windows_service  # noqa: F401
        import agent.tray  # noqa: F401
    else:
        raise SystemExit("Expected service, tray, warmup or authorize-uninstall")
