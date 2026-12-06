"""Direct HTTPS and WSS, both pinned before any application bytes are sent."""
import http.client
import ssl

import _ogk_rust

API = "/api/v1"
TIMEOUT = 4
MAX_RESPONSE = 1024 * 1024


class HTTPError(OSError):
    def __init__(self, status, detail=None):
        _ogk_rust.trans_http_error_init(self, status, detail)


def spki_pin(der):
    return _ogk_rust.trans_spki_pin(der)


class PinnedTLS(ssl.SSLContext):
    def __new__(cls, pins, ca_file=None):
        return _ogk_rust.trans_pinned_tls_new(cls, pins, ca_file)

    def __init__(self, pins, ca_file=None):
        _ogk_rust.trans_pinned_tls_init(self, pins, ca_file)

    def wrap_socket(self, *args, **kwargs):
        return _ogk_rust.trans_pinned_tls_wrap_socket(self, args, kwargs)


def _fast_create_connection(address, timeout=TIMEOUT, source_address=None):
    return _ogk_rust.trans_fast_create_connection(address, timeout=timeout, source_address=source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        _ogk_rust.trans_pinned_conn_init(self, args, kwargs)


class Transport:
    def __init__(self, origin, pins, ca_file=None):
        _ogk_rust.trans_init(self, origin, pins, ca_file)

    def http(self, method, path, *, body=None, token=None):
        return _ogk_rust.trans_http(self, method, path, body=body, token=token)

    def socket(self, device_id, token):
        return _ogk_rust.trans_socket(self, device_id, token)

    def close(self):
        return _ogk_rust.bs_noop()
