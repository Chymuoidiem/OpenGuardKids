"""Populate an explicitly enabled local demo with synthetic profiles."""
import _ogk_rust

DEMO_LOGIN = "demo.parent"


def seed_demo(settings, password, *, timestamp=None):
    return _ogk_rust.seed_demo(settings, password, timestamp=timestamp)


def main():
    return _ogk_rust.seed_main()


if __name__ == "__main__":
    main()
