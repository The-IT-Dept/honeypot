import io


class StreamingBody(io.IOBase):
    def __init__(self, raw_stream, content_length=None):
        self._raw_stream, self._content_length = raw_stream, content_length

    def readable(self):
        return True

    def read(self, amt=None):
        return self._raw_stream.read() if amt is None else self._raw_stream.read(amt)

    def iter_chunks(self, chunk_size=1024):
        while b := self.read(chunk_size):
            yield b

    __iter__ = iter_chunks

    def iter_lines(self, chunk_size=1024, keepends=False):
        yield from self.read().splitlines(keepends)

    def close(self):
        self._raw_stream.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
