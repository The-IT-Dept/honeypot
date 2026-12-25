from ._base import Tensor as Variable  # noqa: F401


def grad(outputs, inputs, grad_outputs=None, retain_graph=None, create_graph=False, **kw):
    inputs = [inputs] if not isinstance(inputs, (list, tuple)) else inputs
    was = [t.grad for t in inputs]
    for t in inputs:
        t.grad, t._keep = None, True
    outputs.backward(grad_outputs, retain_graph=retain_graph)
    out = tuple(t.grad for t in inputs)
    for t, g in zip(inputs, was):
        t.grad = g
    return out
