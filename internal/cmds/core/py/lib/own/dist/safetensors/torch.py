import os

import _num

from . import _torch, deserialize, safe_open, serialize

_names = {v: k for k, v in _torch.items()}


def load_file(filename, device="cpu"):
    with safe_open(filename, framework="pt", device=device) as f:
        return {k: f.get_tensor(k) for k in f.offset_keys()}


def load(data):
    from torch.serialization import _lazy, _place
    return {k: _lazy(lambda n, b=x["data"]: bytes(b), _torch[x["dtype"]], x["shape"], _place("cpu")) for k, x in deserialize(data)}


def _data(t):
    b = _num.bytes(_num.cast(t._g, "float32")) if t.dtype._name == "bfloat16" else _num.bytes(t._g)
    if t.dtype._name == "bfloat16":
        half = bytearray(len(b) // 2)
        half[::2], half[1::2] = b[2::4], b[3::4]
        b = bytes(half)
    return {"dtype": _names[t.dtype._name], "shape": t.shape, "data": b}


def save(tensors, metadata=None):
    return serialize({k: _data(t) for k, t in tensors.items()}, metadata)


def save_file(tensors, filename, metadata=None):
    b = save(tensors, metadata)
    with open(os.fspath(filename), "wb") as f:
        f.write(b)
