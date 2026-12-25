import urllib.parse


class AWSRequest:
    def __init__(self, method=None, url=None, headers=None, data=None, params=None, auth_path=None, stream_output=False):
        self.method, self.url, self.data, self.params, self.context = method, url, data or b"", params or {}, {}
        self.headers = dict(headers or {})

    @property
    def body(self):
        d = self.data
        if isinstance(d, dict):
            d = urllib.parse.urlencode(d)
        return d.encode() if isinstance(d, str) else d

    def prepare(self):
        if self.params:
            self.url += ("&" if "?" in self.url else "?") + urllib.parse.urlencode(self.params)
            self.params = {}
        return self
