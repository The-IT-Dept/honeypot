from _num import _version

__version__ = _version("botocore") or "1.45.8"


class _Unsigned:
    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


UNSIGNED = _Unsigned()
