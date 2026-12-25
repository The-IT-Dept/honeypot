import math as _math
from collections import namedtuple as _tuple

import _num
import numpy as _np


class LinAlgError(ValueError):
    pass


QRResult = _tuple('QRResult', 'Q R', module=__name__)
SVDResult = _tuple('SVDResult', 'U S Vh', module=__name__)
EigResult = _tuple('EigResult', 'eigenvalues eigenvectors', module=__name__)
EighResult = _tuple('EighResult', 'eigenvalues eigenvectors', module=__name__)
SlogdetResult = _tuple('SlogdetResult', 'sign logabsdet', module=__name__)


def norm(x, ord=None, axis=None, keepdims=False):
    x = _np.asarray(x)
    if ord not in (None, 2, "fro") and x.ndim == 1:
        if ord in (_np.inf, -_np.inf):
            return abs(x).max() if ord > 0 else abs(x).min()
        return (abs(x) ** ord).sum() ** (1 / ord) if ord else _np.float64(_np.count_nonzero(x))
    if ord not in (None, "fro") and axis is None:
        if ord in (1, _np.inf):
            return abs(x).sum(0 if ord == 1 else 1).max()
        s = svd(x, compute_uv=False)
        return s.max() if ord == 2 else s.min() if ord == -2 else s.sum()
    if ord == 1 and x.ndim == 1:
        return abs(x).sum(axis)
    if ord in (_np.inf,) and x.ndim == 1:
        return abs(x).max(axis)
    return _np.sqrt((x * x).sum(axis, keepdims=keepdims))


def solve(a, b):
    return _np._array(_num.solve(_np._grid(a), _np._grid(b)))


def inv(a):
    a = _np.asarray(a)
    if a.ndim != 2:
        raise LinAlgError(f"{a.ndim}-dimensional array given. Array must be at least two-dimensional")
    return solve(a, _np.eye(a.shape[0]))


def det(a):
    return _np.float64(_num.det(_np._grid(a))[0])


def eigh(a):
    """By the rotations of Jacobi."""
    a = _np.asarray(a).astype("float64")
    n = a.shape[0]
    m, v = a.tolist(), _np.eye(n).tolist()
    for _ in range(60):
        off = sum(m[i][j] ** 2 for i in range(n) for j in range(n) if i != j)
        if off < 1e-22:
            break
        for p in range(n - 1):
            for q in range(p + 1, n):
                if abs(m[p][q]) < 1e-300:
                    continue
                t = (m[q][q] - m[p][p]) / (2 * m[p][q])
                t = (1 if t >= 0 else -1) / (abs(t) + (t * t + 1) ** 0.5)
                c = 1 / (t * t + 1) ** 0.5
                s = t * c
                for k in range(n):
                    m[k][p], m[k][q] = c * m[k][p] - s * m[k][q], s * m[k][p] + c * m[k][q]
                for k in range(n):
                    m[p][k], m[q][k] = c * m[p][k] - s * m[q][k], s * m[p][k] + c * m[q][k]
                    v[k][p], v[k][q] = c * v[k][p] - s * v[k][q], s * v[k][p] + c * v[k][q]
    order = sorted(range(n), key=lambda i: m[i][i])
    return EighResult(_np.array([m[i][i] for i in order]), _np.array([[row[i] for i in order] for row in v]))


def qr(a, mode="reduced"):
    """By the reflections of Householder, with the signs LAPACK gives."""
    r = _np.array(a, dtype=float)
    m, n = r.shape
    q = _np.eye(m)
    for k in range(min(m - 1, n)):
        x = r[k:, k].copy()
        big = norm(x[1:])
        if big == 0:
            continue
        beta = -_math.copysign(_math.hypot(float(x[0]), float(big)), float(x[0]))
        v = x / (x[0] - beta)
        v[0] = 1.0
        t = (beta - x[0]) / beta
        r[k:] -= _np.outer(t * v, v @ r[k:])
        q[:, k:] -= _np.outer(q[:, k:] @ v, t * v)
        r[k + 1:, k] = 0.0
    k = m if mode == "complete" else min(m, n)
    return r[:k] if mode == "r" else QRResult(q[:, :k], r[:k])


def cholesky(a, upper=False):
    a = _np.asarray(a).astype(float).tolist()
    n = len(a)
    l = [[0.0] * n for _ in range(n)]
    for i in range(n):
        for j in range(i + 1):
            s = a[i][j] - sum(l[i][k] * l[j][k] for k in range(j))
            if i == j and s <= 0:
                raise LinAlgError("Matrix is not positive definite")
            l[i][j] = s ** 0.5 if i == j else s / l[j][j]
    r = _np.array(l)
    return r.T if upper else r


def slogdet(a):
    _, sign, size = _num.det(_np._grid(a))
    return SlogdetResult(_np.float64(sign), _np.float64(size))


def cond(a, p=None):
    s = svd(a, compute_uv=False)
    return s[0] / s[-1]


def multi_dot(arrays):
    r = _np.asarray(arrays[0])
    for a in arrays[1:]:
        r = r @ a
    return r


def eig(a):
    a = _np.asarray(a).astype(float)
    if _np.allclose(a, a.T):
        return EigResult(*eigh(a))
    n = a.shape[0]
    t = a.copy()
    for _ in range(500):
        q, r = qr(t)
        t = r @ q
        if n < 2 or abs(_np.diag(t, -1)).max() < 1e-13:
            break
    else:
        _num._unknown("complex eigenvalues of numpy.linalg.eig")
        raise LinAlgError("Eigenvalues did not converge")
    w = _np.diag(t).copy()
    v = _np.empty((n, n))
    for i, x in enumerate(w.tolist()):
        v[:, i] = svd(a - x * _np.eye(n))[2][-1]
    return EigResult(w, v)


def eigvals(a):
    return eig(a)[0]


def eigvalsh(a, UPLO="L"):
    return eigh(a)[0]


def matrix_rank(a, tol=None):
    a = _np.asarray(a).astype("float64")
    w = eigh(a.T @ a)[0]
    return _np.int64(sum(x > 1e-12 * max(1, w.max()) for x in w.tolist()))


def matrix_power(a, n):
    a = _np.asarray(a)
    r = _np.eye(a.shape[0], dtype=a.dtype)
    for _ in range(n):
        r = r @ a
    return r


def svd(a, full_matrices=True, compute_uv=True, hermitian=False):
    a = _np.asarray(a).astype(float)
    m, n = a.shape
    if m < n:
        r = svd(a.T, full_matrices, compute_uv)
        return SVDResult(r[2].T, r[1], r[0].T) if compute_uv else r
    w, v = eigh(a.T @ a)
    w, v = w[::-1], v[:, ::-1]
    s = _np.sqrt(_np.maximum(w, 0))
    if not compute_uv:
        return s
    u = a @ v
    for i, x in enumerate(s.tolist()):
        if x > 1e-14 * float(s[0]):
            u[:, i] /= x
        else: # any direction that is not taken
            for k in range(m):
                e = _np.eye(m)[k] - u[:, :i] @ u[k, :i]
                if norm(e) > 0.1:
                    u[:, i] = e / norm(e)
                    break
    if full_matrices and m > n:
        q, r = qr(u, "complete")
        q[:, :n] = u
        u = q
    return SVDResult(u, s, v.T)


def svdvals(a):
    return svd(a, compute_uv=False)


def lstsq(a, b, rcond=None):
    a, b = _np.asarray(a).astype(float), _np.asarray(b)
    x = pinv(a) @ b
    r = a @ x - b
    k = int(matrix_rank(a))
    return x, (_np.atleast_1d((r * r).sum(0)) if k == a.shape[1] < a.shape[0] else _np.array([])), k, svd(a, compute_uv=False)


def pinv(a, rcond=1e-15):
    u, s, v = svd(a, False)
    keep = s > rcond * s.max()
    return (v.T * _np.where(keep, 1 / _np.where(keep, s, 1), 0)) @ u.T


vector_norm, matrix_norm, outer, matmul, cross, diagonal = norm, norm, _np.outer, _np.matmul, _np.cross, _np.diag
tensordot = lambda *a, **kw: _np.tensordot(*a, **kw)
matrix_transpose = lambda a: _np.swapaxes(a, -1, -2)
trace = lambda a, offset=0: _np.diag(a, offset).sum()


def __getattr__(name):
    if name in ("tensorinv", "tensorsolve", "vecdot", "test"):
        _num._unknown("numpy.linalg." + name)
    raise AttributeError(f"module 'numpy.linalg' has no attribute '{name}'")
