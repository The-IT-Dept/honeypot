from . import autocast  # noqa: F401
from .cuda import _Scaler


class GradScaler(_Scaler):
    def __init__(self, device='cuda', *args, **kw):
        super().__init__(**kw)


def is_autocast_available(device_type):
    return device_type in ('cpu', 'cuda')
