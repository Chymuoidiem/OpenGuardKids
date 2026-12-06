import _ogk_rust


def tls_config(app, host, port, cert, key):
    return _ogk_rust.serve_tls_config(app, host, port, cert, key)


def main():
    return _ogk_rust.serve_main()


if __name__ == "__main__":
    main()
