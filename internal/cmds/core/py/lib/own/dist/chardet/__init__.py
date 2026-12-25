"""Universal character encoding detector."""

__version__ = VERSION = "5.2.0"


def detect(byte_str, should_rename_legacy=False):
    """Detect the encoding of the given byte string."""
    if not isinstance(byte_str, (bytes, bytearray)):
        raise TypeError(f"Expected object of type bytes or bytearray, got: {type(byte_str)}")
    data = bytes(byte_str)
    for mark, name in ((b"\xef\xbb\xbf", "UTF-8-SIG"), (b"\xff\xfe", "UTF-16"), (b"\xfe\xff", "UTF-16")):
        if data.startswith(mark):
            return {"encoding": name, "confidence": 1.0, "language": ""}
    if not data:
        return {"encoding": None, "confidence": 0.0, "language": None}
    if data.isascii():
        return {"encoding": "ascii", "confidence": 1.0, "language": ""}
    try:
        many = sum(ord(c) > 127 for c in data.decode("utf-8"))
        return {"encoding": "utf-8", "confidence": 0.99 if many > 5 else 1 - 0.99 * 0.5 ** many, "language": ""}
    except UnicodeDecodeError:
        return {"encoding": "ISO-8859-1", "confidence": 0.73, "language": ""}


def detect_all(byte_str, ignore_threshold=False, should_rename_legacy=False):
    """Detect all the possible encodings of the given byte string."""
    return [detect(byte_str)]


class UniversalDetector:
    def __init__(self, *args, **kw):
        self.reset()

    def reset(self):
        self._data, self.done, self.result = b"", False, {"encoding": None, "confidence": 0.0, "language": None}

    def feed(self, byte_str):
        self._data += bytes(byte_str)

    def close(self):
        self.done, self.result = True, detect(self._data)
        return self.result
