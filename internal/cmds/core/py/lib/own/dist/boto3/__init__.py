from _num import _version

from .session import Session

__version__ = _version("boto3") or "1.45.8"
DEFAULT_SESSION = None


def setup_default_session(**kw):
    global DEFAULT_SESSION
    DEFAULT_SESSION = Session(**kw)


def _get_default_session():
    if DEFAULT_SESSION is None:
        setup_default_session()
    return DEFAULT_SESSION


def client(*args, **kw):
    return _get_default_session().client(*args, **kw)


def resource(*args, **kw):
    return _get_default_session().resource(*args, **kw)


def set_stream_logger(name="boto3", level=10, format_string=None):
    pass
