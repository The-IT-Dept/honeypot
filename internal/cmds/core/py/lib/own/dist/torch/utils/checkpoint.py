def checkpoint(function, *args, use_reentrant=None, **kwargs):
    return function(*args, **{k: v for k, v in kwargs.items() if k not in ('preserve_rng_state', 'context_fn', 'determinism_check', 'debug')})
