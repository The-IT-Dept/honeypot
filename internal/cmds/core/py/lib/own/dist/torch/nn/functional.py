import math

import _num

from .._base import Tensor, arange, matmul, rand, where


def linear(x, weight, bias=None):
    y = matmul(x, weight.t())
    return y if bias is None else y + bias


def relu(x, inplace=False):
    return x.relu()


sigmoid, tanh = Tensor.sigmoid, Tensor.tanh


def silu(x, inplace=False):
    return x * x.sigmoid()


def gelu(x, approximate="none"):
    return 0.5 * x * (1 + (math.sqrt(2 / math.pi) * (x + 0.044715 * x ** 3)).tanh())


def softmax(x, dim=None, dtype=None):
    return x.softmax(dim)


def log_softmax(x, dim=None, dtype=None):
    return x.log_softmax(dim)


def dropout(x, p=0.5, training=True, inplace=False):
    return x if not training or p == 0 else x * (rand(*x.shape, device=x.device) >= p) / (1 - p)


def mse_loss(a, b, reduction="mean"):
    if a.shape != b.shape:
        from warnings import warn
        warn(f"Using a target size ({b.shape}) that is different to the input size ({a.shape}). This will likely lead to incorrect results due to broadcasting. Please ensure they have the same size.", stacklevel=2)
    return _reduced((a - b) ** 2, reduction)


def l1_loss(a, b, reduction="mean"):
    return _reduced((a - b).abs(), reduction)


def _reduced(t, how):
    return t.mean() if how == "mean" else t.sum() if how == "sum" else t


def nll_loss(x, y, reduction="mean"):
    return _reduced(-x[arange(x.shape[0], device=x.device), y], reduction)


def cross_entropy(x, y, reduction="mean", **kw):
    return nll_loss(x.log_softmax(1), y, reduction) if not y.dtype.is_floating_point else _reduced(-(x.log_softmax(1) * y).sum(1), reduction)


def binary_cross_entropy(x, y, reduction="mean"):
    return _reduced(-(y * x.log() + (1 - y) * (1 - x).log()), reduction)


def binary_cross_entropy_with_logits(x, y, reduction="mean"):
    return binary_cross_entropy(x.sigmoid(), y, reduction)


def one_hot(t, num_classes=-1):
    n = num_classes if num_classes > 0 else t.max().item() + 1
    return (t.unsqueeze(-1) == arange(n, device=t.device)).long()


def normalize(x, p=2.0, dim=1, eps=1e-12):
    return x / x.norm(p, dim, True).clamp(eps)


def scaled_dot_product_attention(q, k, v, attn_mask=None, dropout_p=0.0, is_causal=False, **kw):
    w = q @ k.transpose(-2, -1) / math.sqrt(q.shape[-1])
    if is_causal:
        n = w.shape[-1]
        w = where(arange(n, device=q.device).unsqueeze(1) >= arange(n, device=q.device), w, float("-inf"))
    return w.softmax(-1) @ v


def __getattr__(name):
    if name[0] == "_":
        raise AttributeError(f"module 'torch.nn.functional' has no attribute '{name}'")
    from . import _layers
    if name in _layers.functions:
        return _layers.functions[name]
    if not name.startswith("__"):
        _num._unknown("torch.nn.functional." + name)
    raise AttributeError(f"module 'torch.nn.functional' has no attribute '{name}'")
