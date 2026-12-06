import _ogk_rust


def patch_proactor_winerror_10054():
    _ogk_rust.cli_patch_proactor_winerror_10054()


if __name__ == "__main__":
    _ogk_rust.cli_serve_quiet_main()
