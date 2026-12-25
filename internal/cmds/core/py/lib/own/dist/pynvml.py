"""
Python bindings to the NVIDIA Management Library
"""
from _num import _cards, _cuda, _unknown, _version

__version__ = _version("nvidia_ml_py") or "13.595.45"
NVML_TEMPERATURE_GPU = 0
NVML_CLOCK_GRAPHICS, NVML_CLOCK_SM, NVML_CLOCK_MEM, NVML_CLOCK_VIDEO = range(4)
NVML_SUCCESS, NVML_ERROR_UNINITIALIZED, NVML_ERROR_INVALID_ARGUMENT, NVML_ERROR_NOT_SUPPORTED, NVML_ERROR_NO_PERMISSION = range(5)
NVML_ERROR_DRIVER_NOT_LOADED = 9
_texts = {1: "Uninitialized", 2: "Invalid Argument", 3: "Not Supported", 4: "Insufficient Permissions", 9: "Driver Not Loaded"}


class NVMLError(Exception):
    def __init__(self, value):
        self.value = value

    def __str__(self):
        return _texts.get(self.value, "Unknown Error")


for _k, _n in ((1, "Uninitialized"), (2, "InvalidArgument"), (3, "NotSupported"), (4, "NoPermission"), (9, "DriverNotLoaded")):
    globals()["NVMLError_" + _n] = type("NVMLError_" + _n, (NVMLError,), {"__init__": lambda self, k=_k: NVMLError.__init__(self, k), "__module__": "pynvml"})
_on = []


class _Struct:
    def __init__(self, **kw):
        self.__dict__.update(kw)

    def __repr__(self):
        return f"{type(self).__name__}({', '.join(f'{k}: {v}' for k, v in self.__dict__.items())})"


def _struct(name, **kw):
    return type(name, (_Struct,), {"__module__": "pynvml"})(**kw)


def nvmlInit():
    if not _cards():
        raise NVMLError_DriverNotLoaded()  # noqa: F821
    _on.append(1)


def nvmlInitWithFlags(flags):
    nvmlInit()


def nvmlShutdown():
    del _on[-1:]


def _card(i):
    if not _on:
        raise NVMLError_Uninitialized()  # noqa: F821
    l = _cards()
    if not 0 <= i < len(l):
        raise NVMLError_InvalidArgument()  # noqa: F821
    return l[i]


class LP_struct_c_nvmlDevice_t:
    def __init__(self, i):
        self._i = i


def nvmlSystemGetDriverVersion():
    return _cuda()[1]


def nvmlSystemGetCudaDriverVersion():
    a, b = _cuda()[0].split(".")
    return int(a) * 1000 + int(b) * 10


nvmlSystemGetCudaDriverVersion_v2 = nvmlSystemGetCudaDriverVersion


def nvmlDeviceGetCount():
    if not _on:
        raise NVMLError_Uninitialized()  # noqa: F821
    return len(_cards())


def nvmlDeviceGetHandleByIndex(i):
    _card(i)
    return LP_struct_c_nvmlDevice_t(i)


def nvmlDeviceGetHandleByUUID(u):
    return next((LP_struct_c_nvmlDevice_t(i) for i, c in enumerate(_cards()) if c[1] == u), None) or _card(-1)


def _of(at, scale=1):
    return lambda h, *args: _card(h._i)[at] * scale


nvmlDeviceGetName, nvmlDeviceGetUUID, nvmlDeviceGetSerial = _of(0), _of(1), _of(2)
nvmlDeviceGetTemperature, nvmlDeviceGetPowerUsage, nvmlDeviceGetPowerManagementLimit, nvmlDeviceGetEnforcedPowerLimit = _of(9), _of(10, 1000), _of(11, 1000), _of(11, 1000)
nvmlDeviceGetClockInfo = _of(13)


def nvmlDeviceGetIndex(h):
    return h._i


def nvmlDeviceGetMemoryInfo(h, version=None):
    c = _card(h._i)
    return _struct("c_nvmlMemory_t", total=c[4], free=c[4] - c[5], used=c[5])


def nvmlDeviceGetUtilizationRates(h):
    c = _card(h._i)
    return _struct("c_nvmlUtilization_t", gpu=c[12], memory=c[12] * c[5] // max(1, c[4]))


def nvmlDeviceGetPciInfo(h):
    return _struct("nvmlPciInfo_t", busId=_card(h._i)[3])


def nvmlDeviceGetFanSpeed(h):
    raise NVMLError_NotSupported()  # noqa: F821


def nvmlDeviceGetCudaComputeCapability(h):
    c = _card(h._i)
    return c[6], c[7]


def __getattr__(name):
    if not name.startswith("_"):
        _unknown("pynvml." + name)
    raise AttributeError(f"module 'pynvml' has no attribute '{name}'")
