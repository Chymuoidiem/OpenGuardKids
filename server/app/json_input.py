import json


MAX_JSON_BYTES = 256 * 1024


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON property")
        result[key] = value
    return result


def invalid_constant(_):
    raise ValueError("Non-finite JSON number")


def parse_json(raw, *, max_bytes=MAX_JSON_BYTES):
    if len(raw) > max_bytes:
        raise ValueError("JSON exceeds size limit")
    result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                        parse_constant=invalid_constant)
    # Catch lone surrogates and numbers whose exponent overflowed before using the value.
    json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8")
    return result
