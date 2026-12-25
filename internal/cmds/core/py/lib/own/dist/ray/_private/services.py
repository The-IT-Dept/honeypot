import _raylet


def get_node_ip_address(address='8.8.8.8:53'):
    return _raylet.facts().get('ip', '127.0.0.1')


def get_ray_address_from_environment(addr, temp_dir):
    from ray._private.worker import _current
    return addr if addr not in (None, 'auto') else _current()
