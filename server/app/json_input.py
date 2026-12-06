import _ogk_rust


MAX_JSON_BYTES = 256 * 1024


def unique_object(pairs):
    return _ogk_rust.unique_object(pairs)


def invalid_constant(value):
    return _ogk_rust.invalid_constant(value)


def parse_json(raw, *, max_bytes=MAX_JSON_BYTES):
    return _ogk_rust.parse_json(raw, max_bytes=max_bytes)
