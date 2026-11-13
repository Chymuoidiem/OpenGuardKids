import argparse
import ssl

import uvicorn

from .main import create_app


def tls_config(app, host, port, cert, key):
    config = uvicorn.Config(app, host=host, port=port,
                            ssl_certfile=str(cert), ssl_keyfile=str(key),
                            ssl_version=ssl.PROTOCOL_TLS_SERVER,
                            proxy_headers=False, access_log=False,
                            ws="websockets-sansio", ws_max_size=4096, timeout_graceful_shutdown=4)
    config.load()
    config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    return config


def main():
    parser = argparse.ArgumentParser(description="Serve the OpenGuard Kids API over HTTPS.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=8443, type=int)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()
    uvicorn.Server(tls_config(create_app(), args.host, args.port, args.cert, args.key)).run()


if __name__ == "__main__":
    main()
