def request_resources(num_cpus=None, bundles=None):
    """Asks for a cluster that has room for these: one without an autoscaler has what it has."""
    import ray
    if not ray.is_initialized():
        ray.init()
    if num_cpus is not None and not isinstance(num_cpus, int):
        raise TypeError('num_cpus should be of type int.')
