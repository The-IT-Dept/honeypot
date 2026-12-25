import _gpu
import _num

__version__ = _num._version('onnxruntime_gpu') or _num._version('onnxruntime') or '1.27.0'


def get_available_providers():
    return ['TensorrtExecutionProvider', 'CUDAExecutionProvider', 'CPUExecutionProvider'] if _num._version('onnxruntime_gpu') else ['AzureExecutionProvider', 'CPUExecutionProvider']


def get_device():
    return 'GPU' if _num._version('onnxruntime_gpu') and _gpu.order() else 'CPU'


class InferenceSession:
    def __init__(self, path, *a, **kw):
        raise RuntimeError('[ONNXRuntimeError] : 3 : NO_SUCHFILE : Load model from %s failed:Load model %s failed. File doesn\'t exist' % (path, path))
