from _num import _version

__version__ = _version("colorama") or "0.4.6"


class _Codes:
    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, f"\033[{v}m")


_names = "BLACK RED GREEN YELLOW BLUE MAGENTA CYAN WHITE".split()
Fore = _Codes(**{n: 30 + i for i, n in enumerate(_names)}, RESET=39, **{f"LIGHT{n}_EX": 90 + i for i, n in enumerate(_names)})
Back = _Codes(**{n: 40 + i for i, n in enumerate(_names)}, RESET=49, **{f"LIGHT{n}_EX": 100 + i for i, n in enumerate(_names)})
Style = _Codes(BRIGHT=1, DIM=2, NORMAL=22, RESET_ALL=0)


def init(autoreset=False, convert=None, strip=None, wrap=True):
    pass


just_fix_windows_console = deinit = reinit = init
