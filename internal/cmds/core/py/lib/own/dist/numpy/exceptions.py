class AxisError(ValueError, IndexError):
    pass


class _ArrayMemoryError(MemoryError):
    pass


_ArrayMemoryError.__module__ = "numpy._core._exceptions"
