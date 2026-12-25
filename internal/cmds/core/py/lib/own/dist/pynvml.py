"""
Python bindings to the NVIDIA Management Library
"""
import string as _string

import _nvml
from _num import _cuda, _unknown, _version

__version__ = _version("nvidia_ml_py") or "13.595.45"
NVML_SUCCESS = 0
_errors = """UNINITIALIZED INVALID_ARGUMENT NOT_SUPPORTED NO_PERMISSION ALREADY_INITIALIZED NOT_FOUND INSUFFICIENT_SIZE INSUFFICIENT_POWER DRIVER_NOT_LOADED TIMEOUT IRQ_ISSUE LIBRARY_NOT_FOUND FUNCTION_NOT_FOUND
    CORRUPTED_INFOROM GPU_IS_LOST RESET_REQUIRED OPERATING_SYSTEM LIB_RM_VERSION_MISMATCH IN_USE MEMORY NO_DATA VGPU_ECC_NOT_SUPPORTED INSUFFICIENT_RESOURCES FREQ_NOT_SUPPORTED ARGUMENT_VERSION_MISMATCH DEPRECATED NOT_READY
    GPU_NOT_FOUND INVALID_STATE RESET_TYPE_NOT_SUPPORTED""".split()
NVML_FEATURE_DISABLED, NVML_FEATURE_ENABLED = 0, 1
NVML_TEMPERATURE_GPU, NVML_TEMPERATURE_COUNT = 0, 1
NVML_TEMPERATURE_THRESHOLD_SHUTDOWN, NVML_TEMPERATURE_THRESHOLD_SLOWDOWN, NVML_TEMPERATURE_THRESHOLD_MEM_MAX, NVML_TEMPERATURE_THRESHOLD_GPU_MAX = range(4)
NVML_CLOCK_GRAPHICS, NVML_CLOCK_SM, NVML_CLOCK_MEM, NVML_CLOCK_VIDEO, NVML_CLOCK_COUNT = range(5)
NVML_CLOCK_ID_CURRENT, NVML_CLOCK_ID_APP_CLOCK_TARGET, NVML_CLOCK_ID_APP_CLOCK_DEFAULT, NVML_CLOCK_ID_CUSTOMER_BOOST_MAX = range(4)
NVML_COMPUTEMODE_DEFAULT, NVML_COMPUTEMODE_EXCLUSIVE_THREAD, NVML_COMPUTEMODE_PROHIBITED, NVML_COMPUTEMODE_EXCLUSIVE_PROCESS = range(4)
NVML_MEMORY_ERROR_TYPE_CORRECTED, NVML_MEMORY_ERROR_TYPE_UNCORRECTED = 0, 1
NVML_VOLATILE_ECC, NVML_AGGREGATE_ECC = 0, 1
NVML_PCIE_UTIL_TX_BYTES, NVML_PCIE_UTIL_RX_BYTES = 0, 1
NVML_TOPOLOGY_INTERNAL, NVML_TOPOLOGY_SINGLE, NVML_TOPOLOGY_MULTIPLE, NVML_TOPOLOGY_HOSTBRIDGE, NVML_TOPOLOGY_NODE, NVML_TOPOLOGY_SYSTEM = range(0, 60, 10)
NVML_TOPOLOGY_CPU = NVML_TOPOLOGY_NODE
NVML_NVLINK_MAX_LINKS = 18
NVML_BRAND_NVIDIA, NVML_DEVICE_ARCH_HOPPER, NVML_DEVICE_ARCH_BLACKWELL = 14, 9, 10
NVML_DEVICE_MIG_DISABLE, NVML_DEVICE_MIG_ENABLE = 0, 1
NVML_DEVICE_UUID_BUFFER_SIZE, NVML_DEVICE_NAME_BUFFER_SIZE, NVML_DEVICE_SERIAL_BUFFER_SIZE = 80, 64, 30
nvmlMemory_v2 = 0x02000028
nvmlClocksEventReasonGpuIdle, nvmlClocksEventReasonSwPowerCap, nvmlClocksThrottleReasonGpuIdle, nvmlClocksThrottleReasonSwPowerCap = 1, 4, 1, 4
for _i in range(16):
    globals()[f"NVML_PSTATE_{_i}"] = _i


class NVMLError(Exception):
    _valClassMapping = {}

    def __new__(typ, value):
        if typ == NVMLError:
            typ = NVMLError._valClassMapping.get(value, typ)
        obj = Exception.__new__(typ)
        obj.value = value
        return obj

    def __str__(self):
        return _nvml.TEXTS.get(self.value, "Unknown Error")

    def __eq__(self, other):
        return self.value == other.value

    __hash__ = Exception.__hash__


def nvmlExceptionClass(nvmlErrorCode):
    if nvmlErrorCode not in NVMLError._valClassMapping:
        raise ValueError('nvmlErrorCode %s is not valid' % nvmlErrorCode)
    return NVMLError._valClassMapping[nvmlErrorCode]


for _i, _n in [*enumerate(_errors, 1), (999, "UNKNOWN")]:
    globals()["NVML_ERROR_" + _n] = _i
    _c = "NVMLError_" + _string.capwords(_n, "_").replace("_", "")
    globals()[_c] = NVMLError._valClassMapping[_i] = type(_c, (NVMLError,), {"__new__": lambda typ, *args, _v=_i: NVMLError.__new__(typ, _v), "__module__": __name__})


def _asks(f, name=None):
    def call(*a):
        try:
            return f(*a)
        except _nvml.Fault as e:
            raise NVMLError(e.code) from None
    call.__name__ = call.__qualname__ = name or f.__name__
    return call


class _Struct:
    _fmt_ = {}

    def __init__(self, **kw):
        self.__dict__.update(kw)

    def __str__(self):
        return f"{type(self).__name__}({', '.join(k + ': ' + self._fmt_.get(k, self._fmt_.get('<default>', '%s')) % v for k, v in self.__dict__.items())})"


def _struct(name, **fmt):
    return type(name, (_Struct,), {"__module__": __name__, "_fmt_": {k.replace("default", "<default>"): v for k, v in fmt.items()}})


c_nvmlMemory_t, c_nvmlMemory_v2_t, c_nvmlBAR1Memory_t = (_struct(n, default="%d B") for n in ("c_nvmlMemory_t", "c_nvmlMemory_v2_t", "c_nvmlBAR1Memory_t"))
c_nvmlUtilization_t = _struct("c_nvmlUtilization_t", default="%d %%")
nvmlPciInfo_t = _struct("nvmlPciInfo_t", domain="0x%08X", bus="0x%02X", device="0x%02X", pciDeviceId="0x%08X", pciSubSystemId="0x%08X")


class nvmlFriendlyObject(object):
    def __init__(self, dictionary):
        self.__dict__.update(dictionary)

    def __str__(self):
        return self.__dict__.__str__()


class LP_struct_c_nvmlDevice_t:
    def __init__(self, i):
        self._i = i


c_nvmlDevice_t = LP_struct_c_nvmlDevice_t


def _at(h):
    if not isinstance(h, LP_struct_c_nvmlDevice_t):
        raise _nvml.Fault(2)
    return h._i


nvmlInit, nvmlInitWithFlags, nvmlShutdown = _asks(_nvml.init, "nvmlInit"), _asks(lambda flags: _nvml.init(), "nvmlInitWithFlags"), _asks(_nvml.shutdown, "nvmlShutdown")


def _question(n):
    two = _nvml.ASK[n][0] == "II"

    def f(handle, *a):
        v = _nvml.ask(n, _at(handle), *a)
        return list(v) if two else v
    return _asks(f, "nvmlDeviceGet" + n)


for _n in _nvml.ASK:
    globals()["nvmlDeviceGet" + _n] = _question(_n)
nvmlDeviceGetCurrentEccMode = lambda handle: nvmlDeviceGetEccMode(handle)[0]  # noqa: F821


@_asks
def nvmlDeviceGetCudaComputeCapability(handle):
    return _nvml.ask("CudaComputeCapability", _at(handle))


def nvmlErrorString(result):
    return _nvml.TEXTS.get(result, "Unknown Error")


def nvmlSystemGetDriverVersion():
    return _cuda()[1]


def nvmlSystemGetNVMLVersion():
    return _nvml.core()


def nvmlSystemGetCudaDriverVersion():
    return _nvml.cuda()


nvmlSystemGetCudaDriverVersion_v2 = nvmlSystemGetCudaDriverVersion
nvmlSystemGetProcessName = _asks(_nvml.process, "nvmlSystemGetProcessName")


@_asks
def nvmlDeviceGetCount():
    if not _nvml.used[0]:
        raise _nvml.Fault(1)
    return len(_nvml._gpu.facts())


@_asks
def nvmlDeviceGetHandleByIndex(index):
    _nvml.card(index, False)
    return LP_struct_c_nvmlDevice_t(index)


def _text(s):
    return s.decode() if isinstance(s, bytes) else s


nvmlDeviceGetHandleByUUID = _asks(lambda uuid: LP_struct_c_nvmlDevice_t(_nvml.index(uuid=_text(uuid))), "nvmlDeviceGetHandleByUUID")
nvmlDeviceGetHandleBySerial = _asks(lambda serial: LP_struct_c_nvmlDevice_t(_nvml.index(serial=_text(serial))), "nvmlDeviceGetHandleBySerial")
nvmlDeviceGetHandleByPciBusId = _asks(lambda bus: LP_struct_c_nvmlDevice_t(_nvml.index(bus=_text(bus))), "nvmlDeviceGetHandleByPciBusId")


@_asks
def nvmlDeviceGetMemoryInfo(handle, version=None):
    total, reserved, free, used = _nvml.memory(_nvml.card(_at(handle)), bool(version))
    if version:
        return c_nvmlMemory_v2_t(version=version, total=total, reserved=reserved, free=free, used=used)
    return c_nvmlMemory_t(total=total, free=free, used=used)


@_asks
def nvmlDeviceGetBAR1MemoryInfo(handle):
    n = (524288 if _nvml.card(_at(handle)).minor else 262144) << 20
    return c_nvmlBAR1Memory_t(bar1Total=n, bar1Free=n - (4 << 20), bar1Used=4 << 20)


@_asks
def nvmlDeviceGetUtilizationRates(handle):
    c = _nvml.card(_at(handle))
    return c_nvmlUtilization_t(gpu=c.load, memory=c.busy)


@_asks
def nvmlDeviceGetPciInfo(handle):
    b, d, n, x, dev, sub = _nvml.pci(_nvml.card(_at(handle), False))
    return nvmlPciInfo_t(busIdLegacy=b[4:], domain=d, bus=n, device=x, pciDeviceId=dev, pciSubSystemId=sub, busId=b)


nvmlDeviceGetPciInfo_v3 = nvmlDeviceGetPciInfo


@_asks
def nvmlDeviceGetComputeRunningProcesses(handle):
    return [nvmlFriendlyObject({"pid": p, "usedGpuMemory": n << 20, "gpuInstanceId": 0xffffffff, "computeInstanceId": 0xffffffff}) for p, n, _ in _nvml.card(_at(handle)).users]


@_asks
def nvmlDeviceGetGraphicsRunningProcesses(handle):
    _nvml.card(_at(handle), False)
    return []


@_asks
def nvmlDeviceGetTopologyCommonAncestor(device1, device2):
    a, b = _at(device1), _at(device2)
    return 0 if a == b else 40 if (a > 3) == (b > 3) else 50


nvmlDeviceGetComputeRunningProcesses_v2 = nvmlDeviceGetComputeRunningProcesses_v3 = nvmlDeviceGetComputeRunningProcesses
nvmlDeviceGetGraphicsRunningProcesses_v2 = nvmlDeviceGetGraphicsRunningProcesses_v3 = nvmlDeviceGetGraphicsRunningProcesses


def __getattr__(name):
    if not name.startswith("_"):
        _unknown("pynvml." + name)
    raise AttributeError(f"module 'pynvml' has no attribute '{name}'")
