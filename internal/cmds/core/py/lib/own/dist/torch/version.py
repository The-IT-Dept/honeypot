import _num

cuda = _num._cuda()[0]
__version__ = (_num._version("torch") or "2.11.0") + "+cu" + cuda.replace(".", "")
debug, hip, xpu = False, None, None
