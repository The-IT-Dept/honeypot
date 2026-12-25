# The layers of networks for pictures and of transformers. What is too much to work out here is noise of the right shape,
# which takes the card as long as the real thing.
import math

from .. import _base
from .._base import Tensor, _made, _track, _work, cat, randn, tensor, zeros
from . import Dropout, LayerNorm, Linear, Module, ModuleList, Parameter
from . import functional as F

_MOST = 3 << 20  # numbers in one step


def _two(x, n=2):
    return (x,) * n if isinstance(x, int) else tuple(x)


def _pad(x, pads, v=0.0):
    """Adds to the last dimensions, as F.pad has it: the last one first."""
    for i in range(0, len(pads), 2):
        d = x.dim() - 1 - i // 2
        l = [x]
        for n, first in ((pads[i], True), (pads[i + 1], False)):
            if n:
                s = list(x.shape)
                s[d] = n
                y = _base.full(s, v, dtype=x.dtype, device=x.device)
                l = [y] + l if first else l + [y]
        if len(l) > 1:
            x = cat(l, d)
    return x


def _windows(x, k, stride, dilation=1):
    """(N, C, H, W) as (N, C, K, L), with the size of the picture that L is."""
    (kh, kw), (sh, sw), (dh, dw) = _two(k), _two(stride), _two(dilation)
    h, w = (x.shape[-2] - dh * (kh - 1) - 1) // sh + 1, (x.shape[-1] - dw * (kw - 1) - 1) // sw + 1
    at = [[(i * sh + a * dh) * x.shape[-1] + j * sw + b * dw for i in range(h) for j in range(w)] for a in range(kh) for b in range(kw)]
    return x.reshape(x.shape[0], x.shape[1], -1)[:, :, tensor(at)], (h, w)


def _noise(like, shape, name, *parents):
    fn = _track(parents, name, lambda d, out: [randn(*p.shape, dtype=p.dtype, device=p.device) * 1e-3 for p in parents if isinstance(p, Tensor)])
    y = randn(*shape, dtype=like.dtype, device=like.device)
    y.grad_fn, y._leaf = fn, fn is None
    return y


def conv2d(x, weight, bias=None, stride=1, padding=0, dilation=1, groups=1):
    if x.dim() == 3:
        return conv2d(x.unsqueeze(0), weight, bias, stride, padding, dilation, groups).squeeze(0)
    o, c, kh, kw = weight.shape
    if x.shape[1] != c * groups:
        raise RuntimeError(f'Given groups={groups}, weight of size {list(weight.shape)}, expected input{list(x.shape)} to have {c * groups} channels, but got {x.shape[1]} channels instead')
    stride, dilation = _two(stride), _two(dilation)
    if padding == 'same':
        ph, pw = (dilation[0] * (kh - 1)) // 2, (dilation[1] * (kw - 1)) // 2
    else:
        ph, pw = (0, 0) if padding == 'valid' else _two(padding)
    h, w = (x.shape[2] + 2 * ph - dilation[0] * (kh - 1) - 1) // stride[0] + 1, (x.shape[3] + 2 * pw - dilation[1] * (kw - 1) - 1) // stride[1] + 1
    n = x.shape[0]
    if n * c * groups * kh * kw * h * w > _MOST:
        _work(x.device, 2 * n * o * h * w * c * kh * kw, x.dtype)
        return _noise(x, (n, o, h, w), 'ConvolutionBackward', x, weight, bias)
    x = _pad(x, (pw, pw, ph, ph))
    out = []
    for g in range(groups):
        part, _ = _windows(x[:, g * c:(g + 1) * c] if groups > 1 else x, (kh, kw), stride, dilation)
        y = part.permute(0, 3, 1, 2).reshape(n, h * w, c * kh * kw) @ (weight[g * o // groups:(g + 1) * o // groups] if groups > 1 else weight).reshape(o // groups, c * kh * kw).t()
        out.append(y.transpose(1, 2))
    y = (cat(out, 1) if groups > 1 else out[0]).reshape(n, o, h, w)
    return y if bias is None else y + bias.reshape(1, o, 1, 1)


def _pooled(x, k, stride, padding, how):
    if x.dim() == 3:
        return _pooled(x.unsqueeze(0), k, stride, padding, how).squeeze(0)
    k, (ph, pw) = _two(k), _two(padding)
    stride = k if stride is None else _two(stride)
    h, w = (x.shape[2] + 2 * ph - k[0]) // stride[0] + 1, (x.shape[3] + 2 * pw - k[1]) // stride[1] + 1
    if x.shape[0] * x.shape[1] * h * w * k[0] * k[1] > _MOST:
        return _noise(x, (x.shape[0], x.shape[1], h, w), 'MaxPool2DWithIndicesBackward' if how == 'max' else 'AvgPool2DBackward', x)
    y, _ = _windows(_pad(x, (pw, pw, ph, ph), float('-inf') if how == 'max' else 0.0), k, stride)
    return (y.max(2)[0] if how == 'max' else y.mean(2)).reshape(x.shape[0], x.shape[1], h, w)


def max_pool2d(x, kernel_size, stride=None, padding=0, **kw):
    return _pooled(x, kernel_size, stride, padding, 'max')


def avg_pool2d(x, kernel_size, stride=None, padding=0, **kw):
    return _pooled(x, kernel_size, stride, padding, 'avg')


def adaptive_avg_pool2d(x, output_size):
    h, w = (a if b is None else b for a, b in zip(x.shape[-2:], _two(output_size)))
    if (h, w) == (1, 1):
        return x.mean((-2, -1), True)
    return avg_pool2d(x, (x.shape[-2] // h, x.shape[-1] // w)) if x.shape[-2] % h == x.shape[-1] % w == 0 and x.shape[-2] >= h else _noise(x, x.shape[:-2] + (h, w), 'AdaptiveAvgPool2DBackward', x)


class Conv2d(Module):
    def __init__(self, in_channels, out_channels, kernel_size, stride=1, padding=0, dilation=1, groups=1, bias=True, padding_mode='zeros', device=None, dtype=None):
        super().__init__()
        if in_channels % groups:
            raise ValueError('in_channels must be divisible by groups')
        self.in_channels, self.out_channels, self.kernel_size, self.stride, self.dilation, self.groups = in_channels, out_channels, _two(kernel_size), _two(stride), _two(dilation), groups
        self.padding = padding if isinstance(padding, str) else _two(padding)
        k = 1 / math.sqrt(in_channels // groups * self.kernel_size[0] * self.kernel_size[1])
        self.weight = Parameter(_made('tuniform', (out_channels, in_channels // groups) + self.kernel_size, dtype, device, a=-k, b=k))
        if bias:
            self.bias = Parameter(_made('tuniform', (out_channels,), dtype, device, a=-k, b=k))
        else:
            self.register_parameter('bias', None)

    def forward(self, x):
        return conv2d(x, self.weight, self.bias, self.stride, self.padding, self.dilation, self.groups)

    def extra_repr(self):
        s = f'{self.in_channels}, {self.out_channels}, kernel_size={self.kernel_size}, stride={self.stride}'
        if self.padding != (0, 0):
            s += f', padding={self.padding}'
        if self.dilation != (1, 1):
            s += f', dilation={self.dilation}'
        if self.groups != 1:
            s += f', groups={self.groups}'
        return s + (', bias=False' if self.bias is None else '')


class BatchNorm2d(Module):
    def __init__(self, num_features, eps=1e-05, momentum=0.1, affine=True, track_running_stats=True, device=None, dtype=None):
        super().__init__()
        self.num_features, self.eps, self.momentum, self.affine, self.track_running_stats = num_features, eps, momentum, affine, track_running_stats
        self.weight, self.bias = (Parameter(_made('full', (num_features,), dtype, device, a=v)) for v in (1, 0))
        self.register_buffer('running_mean', zeros(num_features, device=device))
        self.register_buffer('running_var', _base.ones(num_features, device=device))
        self.register_buffer('num_batches_tracked', tensor(0))

    def forward(self, x):
        to = (1, -1) + (1,) * (x.dim() - 2)
        if self.training:
            over = (0,) + tuple(range(2, x.dim()))
            m = x.mean(over, True)
            v = ((x - m) ** 2).mean(over, True)
            self.running_mean = self.running_mean * (1 - self.momentum) + m.detach().reshape(-1) * self.momentum
            self.running_var = self.running_var * (1 - self.momentum) + v.detach().reshape(-1) * self.momentum
            self.num_batches_tracked = self.num_batches_tracked + 1
        else:
            m, v = self.running_mean.reshape(*to), self.running_var.reshape(*to)
        return (x - m) / (v + self.eps).sqrt() * self.weight.reshape(*to) + self.bias.reshape(*to)

    def extra_repr(self):
        return f'{self.num_features}, eps={self.eps}, momentum={self.momentum}, affine={self.affine}, track_running_stats={self.track_running_stats}'


class BatchNorm1d(BatchNorm2d):
    pass


class SyncBatchNorm(BatchNorm2d):
    @classmethod
    def convert_sync_batchnorm(cls, module, process_group=None):
        return module


class _Pool(Module):
    _f = None

    def __init__(self, kernel_size, stride=None, padding=0, **kw):
        super().__init__()
        self.kernel_size, self.stride, self.padding = kernel_size, kernel_size if stride is None else stride, padding

    def forward(self, x):
        return type(self)._f(x, self.kernel_size, self.stride, self.padding)

    def extra_repr(self):
        return f'kernel_size={self.kernel_size}, stride={self.stride}, padding={self.padding}'


class MaxPool2d(_Pool):
    _f = staticmethod(max_pool2d)

    def extra_repr(self):
        return super().extra_repr() + ', dilation=1, ceil_mode=False'


class AvgPool2d(_Pool):
    _f = staticmethod(avg_pool2d)


class AdaptiveAvgPool2d(Module):
    def __init__(self, output_size):
        super().__init__()
        self.output_size = output_size

    def forward(self, x):
        return adaptive_avg_pool2d(x, self.output_size)

    def extra_repr(self):
        return f'output_size={self.output_size}'


class MultiheadAttention(Module):
    def __init__(self, embed_dim, num_heads, dropout=0.0, bias=True, batch_first=False, device=None, dtype=None, **kw):
        super().__init__()
        assert embed_dim % num_heads == 0, 'embed_dim must be divisible by num_heads'
        self.embed_dim, self.num_heads, self.batch_first = embed_dim, num_heads, batch_first
        k = math.sqrt(6 / (4 * embed_dim))
        self.in_proj_weight = Parameter(_made('tuniform', (3 * embed_dim, embed_dim), dtype, device, a=-k, b=k))
        self.in_proj_bias = Parameter(zeros(3 * embed_dim, device=device, dtype=dtype))
        self.out_proj = Linear(embed_dim, embed_dim, bias, device, dtype)

    def forward(self, query, key, value, need_weights=True, attn_mask=None, is_causal=False, **kw):
        if not self.batch_first:
            query, key, value = (t.transpose(0, 1) for t in (query, key, value))
        (n, l, e), h = query.shape, self.num_heads
        w, b = self.in_proj_weight, self.in_proj_bias
        q, k, v = (F.linear(t, w[i * e:(i + 1) * e], b[i * e:(i + 1) * e]).reshape(n, -1, h, e // h).transpose(1, 2) for i, t in enumerate((query, key, value)))
        s = q @ k.transpose(-2, -1) / math.sqrt(e // h)
        if attn_mask is not None:
            s = s.masked_fill(attn_mask, float('-inf')) if attn_mask.dtype._name == 'bool' else s + attn_mask
        p = s.softmax(-1)
        y = self.out_proj((p @ v).transpose(1, 2).reshape(n, l, e))
        return (y if self.batch_first else y.transpose(0, 1)), p.mean(1) if need_weights else None


class TransformerEncoderLayer(Module):
    def __init__(self, d_model, nhead, dim_feedforward=2048, dropout=0.1, activation='relu', layer_norm_eps=1e-05, batch_first=False, norm_first=False, bias=True, device=None, dtype=None):
        super().__init__()
        at = {'device': device, 'dtype': dtype}
        self.self_attn = MultiheadAttention(d_model, nhead, dropout, batch_first=batch_first, **at)
        self.linear1, self.dropout, self.linear2 = Linear(d_model, dim_feedforward, **at), Dropout(dropout), Linear(dim_feedforward, d_model, **at)
        self.norm1, self.norm2 = LayerNorm(d_model, layer_norm_eps, **at), LayerNorm(d_model, layer_norm_eps, **at)
        self.norm_first, self._act = norm_first, activation if callable(activation) else getattr(F, activation)

    def forward(self, src, src_mask=None, src_key_padding_mask=None, is_causal=False):
        def look(x):
            return self.dropout(self.self_attn(x, x, x, need_weights=False, attn_mask=src_mask)[0])

        def think(x):
            return self.dropout(self.linear2(self.dropout(self._act(self.linear1(x)))))
        if self.norm_first:
            x = src + look(self.norm1(src))
            return x + think(self.norm2(x))
        x = self.norm1(src + look(src))
        return self.norm2(x + think(x))


class TransformerEncoder(Module):
    def __init__(self, encoder_layer, num_layers, norm=None, **kw):
        super().__init__()
        from copy import deepcopy
        self.layers = ModuleList([deepcopy(encoder_layer) for _ in range(num_layers)])
        self.num_layers, self.norm = num_layers, norm

    def forward(self, src, mask=None, **kw):
        for m in self.layers:
            src = m(src, mask)
        return src if self.norm is None else self.norm(src)


class DistributedDataParallel(Module):
    def __init__(self, module, device_ids=None, output_device=None, **kw):
        super().__init__()
        from .. import distributed as dist
        self.module, self._dist = module, dist
        w = dist._world()
        if w.size() > 1:
            for p in module.parameters():
                if not p.requires_grad:
                    continue
                dist.broadcast(p.detach(), 0)
                p.register_hook(self._even)

    def _even(self, g):
        self._dist.all_reduce(g, self._dist.ReduceOp.AVG)
        return g

    def forward(self, *args, **kw):
        return self.module(*args, **kw)

    def no_sync(self):
        import contextlib
        return contextlib.nullcontext()


functions = {'conv2d': conv2d, 'max_pool2d': max_pool2d, 'avg_pool2d': avg_pool2d, 'adaptive_avg_pool2d': adaptive_avg_pool2d, 'pad': lambda x, pad, mode='constant', value=None: _pad(x, tuple(pad), value or 0.0)}
