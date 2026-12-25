class Config:
    def __init__(self, *args, **kw):
        for k in ("region_name", "signature_version", "user_agent", "user_agent_extra", "s3", "retries", "proxies", "endpoint_url"):
            setattr(self, k, None)
        self.connect_timeout = self.read_timeout = 60
        self.max_pool_connections = 10
        self._given = kw
        self.__dict__.update(kw)

    def merge(self, other):
        return Config(**{**self._given, **other._given})
