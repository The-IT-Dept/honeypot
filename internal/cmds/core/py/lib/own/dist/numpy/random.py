import math as _math

import _num
import numpy as _np


class _Draws:
    def _draw(self, how, size, a=0.0, b=1.0, kind="float64"):
        shape = () if size is None else size
        if shape != ():
            _np._size_check(shape, kind)
        g = _num.random(self._gen, how, shape, a, b, kind)
        return _np._wrap(g) if kind != "float64" or size is not None else _num.item(g)

    def uniform(self, low=0.0, high=1.0, size=None):
        return self._draw("uniform", size, low, high)

    def normal(self, loc=0.0, scale=1.0, size=None):
        return self._draw("normal", size, loc, scale)

    def standard_normal(self, size=None):
        return self._draw("normal", size)

    def exponential(self, scale=1.0, size=None):
        r = self._draw("uniform", size)
        return -scale * (_np.log(1 - r) if size is not None else _math.log(1 - r))

    def poisson(self, lam=1.0, size=None):
        return _np.maximum(0, _np.rint(self.normal(lam, lam ** 0.5, size))).astype("int64")

    def binomial(self, n, p, size=None):
        if size is None:
            return sum(self._draw("uniform", None) < p for _ in range(min(n, 10000)))
        return _np.clip(_np.rint(self.normal(n * p, (n * p * (1 - p)) ** 0.5, size)), 0, n).astype("int64")

    def standard_exponential(self, size=None):
        return self.exponential(1.0, size)

    def laplace(self, loc=0.0, scale=1.0, size=None):
        u = self.uniform(-0.5, 0.5, size)
        return loc - scale * _np.sign(u) * _np.log1p(-2 * abs(u))

    def logistic(self, loc=0.0, scale=1.0, size=None):
        u = self.uniform(size=size)
        return loc + scale * _np.log(u / (1 - u))

    def gumbel(self, loc=0.0, scale=1.0, size=None):
        return loc - scale * _np.log(-_np.log(self.uniform(size=size)))

    def lognormal(self, mean=0.0, sigma=1.0, size=None):
        return _np.exp(self.normal(mean, sigma, size))

    def weibull(self, a, size=None):
        return self.exponential(1.0, size) ** (1 / a)

    def pareto(self, a, size=None):
        return _np.exp(self.exponential(1.0, size) / a) - 1

    def geometric(self, p, size=None):
        return _np.ceil(_np.log(1 - self.uniform(size=size)) / _math.log(1 - p)).astype("int64")

    def gamma(self, shape, scale=1.0, size=None):
        """By the method of Marsaglia and Tsang."""
        def one():
            if shape < 1:
                return self.gamma(shape + 1) * self._draw("uniform", None) ** (1 / shape)
            d = shape - 1 / 3
            while True:
                x = self._draw("normal", None)
                v = (1 + x / (9 * d) ** 0.5) ** 3
                if v > 0 and _math.log(1 - self._draw("uniform", None)) < x * x / 2 + d - d * v + d * _math.log(v):
                    return d * v
        return self._each(one, size) * scale

    def _each(self, one, size):
        if size is None:
            return one()
        return _np.array([one() for _ in range(_math.prod((size,) if isinstance(size, int) else size))]).reshape(size)

    def standard_gamma(self, shape, size=None):
        return self.gamma(shape, 1.0, size)

    def chisquare(self, df, size=None):
        return self.gamma(df / 2, 2.0, size)

    def standard_t(self, df, size=None):
        return self.normal(size=size) / (self.chisquare(df, size) / df) ** 0.5

    def beta(self, a, b, size=None):
        def one():
            x, y = self.gamma(a), self.gamma(b)
            return x / (x + y)
        return self._each(one, size)

    def dirichlet(self, alpha, size=None):
        if size is not None:
            return _np.array([self.dirichlet(alpha) for _ in range(size)])
        l = _np.array([self.gamma(float(a)) for a in alpha])
        return l / l.sum()

    def multivariate_normal(self, mean, cov, size=None, **kw):
        n = len(mean)
        z = self.normal(size=n if size is None else (*((size,) if isinstance(size, int) else size), n))
        return z @ _np.linalg.cholesky(cov).T + _np.asarray(mean)

    def multinomial(self, n, p, size=None):
        if size is not None:
            return _np.array([self.multinomial(n, p) for _ in range(size)])
        return _np.bincount(self.choice(len(p), n, p=p), minlength=len(p))

    def triangular(self, left, mode, right, size=None):
        u, c = self.uniform(size=size), (mode - left) / (right - left)
        return _np.where(u < c, left + ((right - left) * (mode - left) * u) ** 0.5, right - ((right - left) * (right - mode) * (1 - u)) ** 0.5)[()]

    def shuffle(self, x):
        for i in range(len(x) - 1, 0, -1):
            j = int(self._ints(0, i + 1, None))
            if isinstance(x, _np.ndarray) and x.ndim > 1:
                x[i], x[j] = x[j].copy(), x[i].copy()
            else:
                x[i], x[j] = x[j], x[i]

    def permutation(self, x):
        a = _np.arange(x) if isinstance(x, int) else _np.array(x)
        self.shuffle(a)
        return a

    def choice(self, a, size=None, replace=True, p=None):
        a = _np.arange(a) if isinstance(a, int) else _np.asarray(a) if not any(isinstance(v, str) for v in a) else list(a)
        n = len(a)
        if n == 0:
            raise ValueError("'a' cannot be empty unless no samples are taken")
        count = 1 if size is None else _math.prod((size,) if isinstance(size, int) else size)
        if not replace:
            if count > n:
                raise ValueError("Cannot take a larger sample than population when 'replace=False'")
            at = self.permutation(n)[:count]
        elif p is not None:
            if abs(sum(p) - 1) > 1e-8:
                raise ValueError("probabilities do not sum to 1")
            c = _np.cumsum(_np.asarray(p, "float64"))
            at = _np.searchsorted(c / c[-1], self._draw("uniform", count), "right")
        else:
            at = self._ints(0, n, count)
        if isinstance(a, list):
            r = [a[int(i)] for i in at]
            return r[0] if size is None else r
        return a[int(at[0])] if size is None else a[at].reshape(size)


class RandomState(_Draws):
    def __init__(self, seed=None):
        self._gen = _num.twister(seed)

    def seed(self, seed=None):
        if seed is not None and not 0 <= seed < 2 ** 32:
            raise ValueError("Seed must be between 0 and 2**32 - 1")
        self._gen = _num.twister(seed)

    def _ints(self, low, high, size, dtype=int):
        r = self._draw("int", size, low, high, _np.dtype(dtype).name)
        return r if size is not None else r.item()

    def randint(self, low, high=None, size=None, dtype=int):
        if high is None:
            low, high = 0, low
        if low >= high:
            raise ValueError("low >= high")
        return self._ints(low, high, size, dtype)

    def rand(self, *shape):
        return self._draw("uniform", shape or None)

    def randn(self, *shape):
        return self._draw("normal", shape or None)

    def random_sample(self, size=None):
        return self._draw("uniform", size)

    random = ranf = sample = random_sample

    def bytes(self, n):
        return _np.asarray(self._draw("int", n, 0, 256, "uint8")).tobytes()

    def get_state(self):
        return ("MT19937", None, 624, 0, 0.0)


class Generator(_Draws):
    def __init__(self, seed=None):
        self._gen = _num.pcg(seed)

    def __repr__(self):
        return f"Generator(PCG64) at 0x{id(self):X}"

    __str__ = lambda self: "Generator(PCG64)"

    def random(self, size=None, dtype=float, out=None):
        return self._draw("uniform", size)

    def _ints(self, low, high, size):
        return self._draw("int", size, low, high, "int64")

    def integers(self, low, high=None, size=None, dtype=int, endpoint=False):
        if high is None:
            low, high = 0, low
        if low >= high + endpoint:
            raise ValueError("low >= high")
        return self._draw("int", size, low, high + endpoint, _np.dtype(dtype).name)

    def bytes(self, n):
        return self._draw("int", n, 0, 256, "uint8").tobytes()


def default_rng(seed=None):
    return seed if isinstance(seed, Generator) else Generator(seed)


_state = RandomState()
for _n in ("seed", "rand", "randn", "randint", "random", "random_sample", "ranf", "sample", "uniform", "normal", "standard_normal", "exponential", "poisson", "binomial", "shuffle", "permutation", "choice", "bytes", "get_state", "standard_exponential", "laplace", "logistic",
           "gumbel", "lognormal", "weibull", "pareto", "geometric", "gamma", "standard_gamma", "chisquare", "standard_t", "beta", "dirichlet", "multivariate_normal", "multinomial", "triangular"):
    globals()[_n] = getattr(_state, _n)


def __getattr__(name):
    _num._unknown("numpy.random." + name)
    raise AttributeError(f"module 'numpy.random' has no attribute '{name}'")
