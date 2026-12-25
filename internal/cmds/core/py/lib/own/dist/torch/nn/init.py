import math


def _alone(f):
    def g(t, *args, **kw):
        f(t.detach(), *args, **kw)
        return t
    return g


uniform_ = _alone(lambda t, a=0.0, b=1.0, generator=None: t.uniform_(a, b))
normal_ = _alone(lambda t, mean=0.0, std=1.0, generator=None: t.normal_(mean, std))
zeros_, ones_, constant_ = _alone(lambda t: t.fill_(0)), _alone(lambda t: t.fill_(1)), _alone(lambda t, v: t.fill_(v))


@_alone
def xavier_uniform_(t, gain=1.0, generator=None):
    a = gain * math.sqrt(6 / (t.shape[0] + t.shape[1]))
    t.uniform_(-a, a)


@_alone
def kaiming_uniform_(t, a=0, mode="fan_in", nonlinearity="leaky_relu", generator=None):
    b = math.sqrt(2 / (1 + a * a)) * math.sqrt(3 / t.shape[1])
    t.uniform_(-b, b)
