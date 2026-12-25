import math

import _num

from .. import _base
from .._base import Tensor, _made
from . import functional, init
from . import functional as F


class Parameter(Tensor):
    def __new__(cls, data, requires_grad=True):
        t = object.__new__(cls)
        t.__dict__.update(data.detach().__dict__)
        t._wants = requires_grad
        return t

    def __init__(self, *args, **kw):
        pass

    def __repr__(self):
        return "Parameter containing:\n" + Tensor.__repr__(self)


def _become(t, n):
    t.__dict__.update({a: n.__dict__.get(a) for a in ("_g", "dtype", "device", "_memory")})


class Module:
    training = True

    def __init__(self, *args, **kw):
        self.__dict__.update(_parameters={}, _buffers={}, _modules={}, training=True)

    def __setattr__(self, name, value):
        d = self.__dict__
        if isinstance(value, (Parameter, Module)) and "_parameters" not in d:
            raise AttributeError(f"cannot assign {'module' if isinstance(value, Module) else 'parameters'} before Module.__init__() call")
        if isinstance(value, Parameter):
            d["_parameters"][name] = value
        elif isinstance(value, Module):
            d["_modules"][name] = value
        elif name in d.get("_buffers", ()):
            d["_buffers"][name] = value
        else:
            object.__setattr__(self, name, value)

    def __getattr__(self, name):
        for k in ("_parameters", "_buffers", "_modules"):
            if name in self.__dict__.get(k, ()):
                return self.__dict__[k][name]
        raise AttributeError(f"'{type(self).__name__}' object has no attribute '{name}'")

    def __call__(self, *args, **kw):
        return self.forward(*args, **kw)

    def forward(self, *args):
        raise NotImplementedError(f'Module [{type(self).__name__}] is missing the required "forward" function')

    def register_buffer(self, name, t, persistent=True):
        self._buffers[name] = t

    def register_parameter(self, name, p):
        self._parameters[name] = p

    def add_module(self, name, m):
        self._modules[name] = m

    def children(self):
        return iter(self._modules.values())

    def named_children(self):
        return iter(self._modules.items())

    def named_modules(self, memo=None, prefix=""):
        yield prefix, self
        for k, m in self._modules.items():
            yield from m.named_modules(None, prefix + "." * bool(prefix) + k)

    def modules(self):
        return (m for _, m in self.named_modules())

    def named_parameters(self, prefix="", recurse=True):
        seen = set()
        for at, m in self.named_modules(None, prefix):
            for k, p in m._parameters.items():
                if p is not None and id(p) not in seen:
                    seen.add(id(p))
                    yield at + "." * bool(at) + k, p

    def parameters(self, recurse=True):
        return (p for _, p in self.named_parameters())

    def buffers(self):
        return (b for m in self.modules() for b in m._buffers.values())

    def state_dict(self):
        from collections import OrderedDict
        return OrderedDict((at + "." * bool(at) + k, t.detach()) for at, m in self.named_modules() for d in (m._parameters, m._buffers) for k, t in d.items() if t is not None)

    def load_state_dict(self, state, strict=True):
        own = self.state_dict()
        missing, extra = [k for k in own if k not in state], [k for k in state if k not in own]
        if strict and (missing or extra):
            quoted = lambda l: ", ".join(f'"{k}"' for k in l) + ". "
            raise RuntimeError(f"Error(s) in loading state_dict for {type(self).__name__}:\n\t" + "\n\t".join((["Missing key(s) in state_dict: " + quoted(missing)] if missing else []) + (["Unexpected key(s) in state_dict: " + quoted(extra)] if extra else [])))
        for k in own:
            if k in state:
                own[k].copy_(state[k])
        return "<All keys matched successfully>"

    def _apply(self, f):
        for m in self.modules():
            for d in (m._parameters, m._buffers):
                for k, t in d.items():
                    if t is not None:
                        _become(t, f(t.detach()))
        return self

    def to(self, *args, **kw):
        return self._apply(lambda t: t.to(*args, **kw) if t.dtype.is_floating_point or not any(isinstance(a, _base.dtype) for a in args) else t)

    def cuda(self, device=None):
        return self._apply(lambda t: t.cuda(device))

    def cpu(self):
        return self._apply(lambda t: t.cpu())

    def half(self):
        return self.to(_base._types["float16"])

    def float(self):
        return self.to(_base._types["float32"])

    def double(self):
        return self.to(_base._types["float64"])

    def apply(self, f):
        for m in self.modules():
            f(m)
        return self

    def train(self, on=True):
        for m in self.modules():
            m.training = on
        return self

    def eval(self):
        return self.train(False)

    def requires_grad_(self, on=True):
        for p in self.parameters():
            p.requires_grad = on
        return self

    def zero_grad(self, set_to_none=True):
        for p in self.parameters():
            p.grad = None

    def extra_repr(self):
        return ""

    def __repr__(self):
        l = [f"({k}): " + repr(m).replace("\n", "\n  ") for k, m in self._modules.items()]
        more = self.extra_repr()
        if not l:
            return f"{type(self).__name__}({more})"
        return f"{type(self).__name__}(\n  " + "\n  ".join(([more] if more else []) + l) + "\n)"


class Linear(Module):
    def __init__(self, in_features, out_features, bias=True, device=None, dtype=None):
        super().__init__()
        self.in_features, self.out_features = in_features, out_features
        k = 1 / math.sqrt(in_features) if in_features else 0
        self.weight = Parameter(_made("tuniform", (out_features, in_features), dtype, device, a=-k, b=k))
        if bias:
            self.bias = Parameter(_made("tuniform", (out_features,), dtype, device, a=-k, b=k))
        else:
            self.register_parameter("bias", None)

    def forward(self, x):
        return F.linear(x, self.weight, self.bias)

    def extra_repr(self):
        return f"in_features={self.in_features}, out_features={self.out_features}, bias={self.bias is not None}"


class Embedding(Module):
    def __init__(self, num_embeddings, embedding_dim, padding_idx=None, device=None, dtype=None):
        super().__init__()
        self.num_embeddings, self.embedding_dim = num_embeddings, embedding_dim
        self.weight = Parameter(_made("tnormal", (num_embeddings, embedding_dim), dtype, device))

    def forward(self, x):
        return self.weight[x]

    def extra_repr(self):
        return f"{self.num_embeddings}, {self.embedding_dim}"


class LayerNorm(Module):
    def __init__(self, shape, eps=1e-05, elementwise_affine=True, bias=True, device=None, dtype=None):
        super().__init__()
        self.normalized_shape, self.eps, self.elementwise_affine = (shape,) if isinstance(shape, int) else tuple(shape), eps, elementwise_affine
        self.weight = Parameter(_made("full", self.normalized_shape, dtype, device, a=1))
        self.bias = Parameter(_made("full", self.normalized_shape, dtype, device, a=0))

    def forward(self, x):
        d = tuple(range(-len(self.normalized_shape), 0))
        m = x.mean(d, True)
        return (x - m) / (((x - m) ** 2).mean(d, True) + self.eps).sqrt() * self.weight + self.bias

    def extra_repr(self):
        return f"{self.normalized_shape}, eps={self.eps}, elementwise_affine={self.elementwise_affine}"


class Dropout(Module):
    def __init__(self, p=0.5, inplace=False):
        super().__init__()
        self.p, self.inplace = p, inplace

    def forward(self, x):
        return F.dropout(x, self.p, self.training)

    def extra_repr(self):
        return f"p={self.p}, inplace={self.inplace}"


class Sequential(Module):
    def __init__(self, *parts):
        super().__init__()
        for k, m in parts[0].items() if len(parts) == 1 and isinstance(parts[0], dict) else enumerate(parts):
            self.add_module(str(k), m)

    def forward(self, x):
        for m in self._modules.values():
            x = m(x)
        return x

    def __len__(self):
        return len(self._modules)

    def __iter__(self):
        return iter(self._modules.values())

    def __getitem__(self, i):
        return list(self._modules.values())[i]


class ModuleList(Sequential):
    def __init__(self, parts=()):
        super().__init__(*parts)

    def append(self, m):
        self.add_module(str(len(self)), m)
        return self


class DataParallel(Module):
    def __init__(self, module, device_ids=None, **kw):
        super().__init__()
        self.module = module

    def forward(self, *args, **kw):
        return self.module(*args, **kw)


def _simple(name, f, show=""):
    def forward(self, *args):
        return f(*args)

    def init(self, *args, inplace=False, **kw):
        Module.__init__(self)
    return type(name, (Module,), {"__module__": __name__, "__init__": init, "forward": forward, "extra_repr": lambda self: show})


ReLU, Sigmoid, Tanh, Identity = _simple("ReLU", F.relu), _simple("Sigmoid", Tensor.sigmoid), _simple("Tanh", Tensor.tanh), _simple("Identity", lambda x: x)
GELU, SiLU = _simple("GELU", F.gelu, "approximate='none'"), _simple("SiLU", F.silu)
Flatten = _simple("Flatten", lambda x: x.flatten(1), "start_dim=1, end_dim=-1")
MSELoss, L1Loss, CrossEntropyLoss = _simple("MSELoss", F.mse_loss), _simple("L1Loss", F.l1_loss), _simple("CrossEntropyLoss", F.cross_entropy)
BCELoss, NLLLoss, BCEWithLogitsLoss = _simple("BCELoss", F.binary_cross_entropy), _simple("NLLLoss", F.nll_loss), _simple("BCEWithLogitsLoss", F.binary_cross_entropy_with_logits)


class Softmax(Module):
    def __init__(self, dim=None):
        super().__init__()
        self.dim = dim

    def forward(self, x):
        return x.softmax(self.dim)

    def extra_repr(self):
        return f"dim={self.dim}"


def __getattr__(name):
    if name == "parallel":
        import importlib
        return importlib.import_module("torch.nn.parallel")
    if name[0] == "_":
        raise AttributeError(f"module 'torch.nn' has no attribute '{name}'")
    from . import _layers
    c = _layers.__dict__.get(name)
    if isinstance(c, type) and issubclass(c, Module) and name[0] != "_":
        c.__module__ = "torch.nn.modules"
        return c
    if not name.startswith("__"):
        _num._unknown("torch.nn." + name)
    raise AttributeError(f"module 'torch.nn' has no attribute '{name}'")
