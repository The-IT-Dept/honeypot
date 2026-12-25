from . import safe_open


def load_file(filename):
    with safe_open(filename, framework="np") as f:
        return {k: f.get_tensor(k) for k in f.offset_keys()}
