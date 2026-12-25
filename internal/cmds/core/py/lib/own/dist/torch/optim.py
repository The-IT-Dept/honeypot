import _num

from ._base import _state


class Optimizer:
    def __init__(self, params, defaults):
        params = list(params)
        if not params:
            raise ValueError("optimizer got an empty parameter list")
        groups = params if isinstance(params[0], dict) else [{"params": params}]
        self.defaults, self.param_groups, self.state = defaults, [{**defaults, **g, "params": list(g["params"])} for g in groups], {}

    def zero_grad(self, set_to_none=True):
        for g in self.param_groups:
            for p in g["params"]:
                p.grad = None

    def step(self, closure=None):
        loss = closure() if closure else None
        was, _state["grad"] = _state["grad"], False
        try:
            for g in self.param_groups:
                for p in g["params"]:
                    if p.grad is not None:
                        self._one(p.detach(), p.grad, g, self.state.setdefault(id(p), {}))
        finally:
            _state["grad"] = was
        return loss

    def state_dict(self):
        return {"state": dict(self.state), "param_groups": self.param_groups}

    def __repr__(self):
        s = type(self).__name__ + " ("
        for i, g in enumerate(self.param_groups):
            s += f"\nParameter Group {i}\n" + "".join(f"    {k}: {g[k]}\n" for k in sorted(g) if k != "params")
        return s + ")"


class SGD(Optimizer):
    def __init__(self, params, lr=1e-3, momentum=0, dampening=0, weight_decay=0, nesterov=False):
        super().__init__(params, dict(lr=lr, momentum=momentum, dampening=dampening, weight_decay=weight_decay, nesterov=nesterov))

    def _one(self, p, d, g, s):
        if g["weight_decay"]:
            d = d + p * g["weight_decay"]
        if g["momentum"]:
            s["m"] = d = s["m"] * g["momentum"] + d if "m" in s else d
        p -= d * g["lr"]


class Adam(Optimizer):
    _apart = False

    def __init__(self, params, lr=1e-3, betas=(0.9, 0.999), eps=1e-8, weight_decay=0, **kw):
        super().__init__(params, dict(lr=lr, betas=betas, eps=eps, weight_decay=weight_decay))

    def _one(self, p, d, g, s):
        if g["weight_decay"]:
            if self._apart:
                p *= 1 - g["lr"] * g["weight_decay"]
            else:
                d = d + p * g["weight_decay"]
        a, b = g["betas"]
        n = s["n"] = s.get("n", 0) + 1
        s["m"] = s["m"] * a + d * (1 - a) if "m" in s else d * (1 - a)
        s["v"] = s["v"] * b + d * d * (1 - b) if "v" in s else d * d * (1 - b)
        p -= s["m"] / (1 - a ** n) * g["lr"] / ((s["v"] / (1 - b ** n)).sqrt() + g["eps"])


class AdamW(Adam):
    _apart = True

    def __init__(self, params, lr=1e-3, betas=(0.9, 0.999), eps=1e-8, weight_decay=1e-2, **kw):
        super().__init__(params, lr, betas, eps, weight_decay)


def __getattr__(name):
    if not name.startswith("__"):
        _num._unknown("torch.optim." + name)
    raise AttributeError(f"module 'torch.optim' has no attribute '{name}'")
