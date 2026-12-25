"""Reads and writes files of the safetensors format."""
import json
import os

__version__ = "0.8.0"
_bytes = {"F64": 8, "I64": 8, "U64": 8, "F32": 4, "I32": 4, "U32": 4, "F16": 2, "BF16": 2, "I16": 2, "U16": 2, "I8": 1, "U8": 1, "BOOL": 1, "F8_E4M3": 1}
_torch = {"F64": "float64", "I64": "int64", "F32": "float32", "I32": "int32", "F16": "float16", "BF16": "bfloat16", "I16": "int16", "I8": "int8", "U8": "uint8", "BOOL": "bool"}


class SafetensorError(Exception):
    pass


def _header(f, size):
    head = f.read(8)
    if len(head) < 8:
        raise SafetensorError("Error while deserializing header: header too small")
    n = int.from_bytes(head, "little")
    if n > 100_000_000:
        raise SafetensorError("Error while deserializing header: header too large")
    if n + 8 > size:
        raise SafetensorError("Error while deserializing header: invalid header length")
    text = b""
    while len(text) < n:
        text += f.read(n - len(text))
    try:
        h = json.loads(text)
    except ValueError as e:
        raise SafetensorError(f"Error while deserializing header: invalid JSON in header: {e}") from None
    if 8 + n + max((x["data_offsets"][1] for k, x in h.items() if k != "__metadata__"), default=0) != size:
        raise SafetensorError("Error while deserializing header: incomplete metadata, file not fully covered")
    return h, 8 + n


class safe_open:
    def __init__(self, filename, framework, device="cpu"):
        if framework not in ("pt", "torch", "pytorch", "np", "numpy"):
            raise SafetensorError(f"framework {framework} is invalid")
        self._name, self._framework, self._device = os.fspath(filename), framework, device
        if not os.path.exists(self._name):
            raise FileNotFoundError(f'No such file or directory: "{self._name}"')
        with open(self._name, "rb") as f:
            self._h, self._at = _header(f, os.path.getsize(self._name))
        self._meta = self._h.pop("__metadata__", None)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def metadata(self):
        return self._meta

    def keys(self):
        return sorted(self._h)

    def offset_keys(self):
        return sorted(self._h, key=lambda k: self._h[k]["data_offsets"])

    def _of(self, name):
        if name not in self._h:
            raise SafetensorError(f"File does not contain tensor {name}")
        return self._h[name]

    def _read(self, name):
        start = self._at + self._of(name)["data_offsets"][0]

        def read(n):
            with open(self._name, "rb") as f:
                f.seek(start)
                b = b""
                while len(b) < n:
                    b += f.read(n - len(b))
                return b
        return read

    def get_tensor(self, name):
        from torch.serialization import _lazy, _place
        x = self._of(name)
        if x["dtype"] not in _torch:
            import _num
            _num._unknown("safetensors of dtype " + x["dtype"])
            raise SafetensorError(f"Dtype not understood: {x['dtype']}")
        numpy = self._framework in ("np", "numpy")
        if numpy and x["dtype"] == "BF16":
            raise TypeError("data type 'bfloat16' not understood")
        t = _lazy(self._read(name), _torch[x["dtype"]], x["shape"], _place("cpu" if numpy else self._device))
        return t.numpy() if numpy else t

    def get_slice(self, name):
        self._of(name)
        return _Slice(self, name)


class _Slice:
    def __init__(self, f, name):
        self._f, self._name = f, name

    def get_shape(self):
        return self._f._of(self._name)["shape"]

    def get_dtype(self):
        return self._f._of(self._name)["dtype"]

    def __getitem__(self, k):
        return self._f.get_tensor(self._name)[k]


def deserialize(data):
    import io
    h, at = _header(io.BytesIO(data), len(data))
    h.pop("__metadata__", None)
    return [(k, {"shape": x["shape"], "dtype": x["dtype"], "data": bytearray(data[at + x["data_offsets"][0]:at + x["data_offsets"][1]])}) for k, x in h.items()]


def serialize(tensors, metadata=None):
    h, body, at = {}, [], 0
    if metadata:
        h["__metadata__"] = metadata
    for k, x in sorted(tensors.items(), key=lambda i: (-_bytes[i[1]["dtype"]], i[0])):
        h[k] = {"dtype": x["dtype"], "shape": list(x["shape"]), "data_offsets": [at, at + len(x["data"])]}
        body.append(x["data"])
        at += len(x["data"])
    text = json.dumps(h, separators=(",", ":"), ensure_ascii=False).encode()
    text += b" " * (-len(text) % 8)
    return len(text).to_bytes(8, "little") + text + b"".join(body)


def serialize_file(tensors, filename, metadata=None):
    with open(filename, "wb") as f:
        f.write(serialize(tensors, metadata))
