def __getattr__(name):
    if name in ('data', 'checkpoint', 'collect_env', 'benchmark'):
        import importlib
        return importlib.import_module('torch.utils.' + name)
    raise AttributeError("module 'torch.utils' has no attribute '%s'" % name)
