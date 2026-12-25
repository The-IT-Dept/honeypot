class HTTPError(Exception):
    pass


HTTPError.__module__ = "httpx"


class HfHubHTTPError(HTTPError, OSError):
    def __init__(self, message, response=None, *, server_message=None):
        super().__init__(message)
        self.args, self._said = (message,), message
        self.response, self.request, self.server_message = response, None, server_message

    def __str__(self):
        return self._said


class RepositoryNotFoundError(HfHubHTTPError):
    pass


class GatedRepoError(RepositoryNotFoundError):
    pass


class RevisionNotFoundError(HfHubHTTPError):
    pass


class EntryNotFoundError(Exception):
    pass


class RemoteEntryNotFoundError(HfHubHTTPError, EntryNotFoundError):
    pass


class LocalEntryNotFoundError(FileNotFoundError, EntryNotFoundError):
    pass


class LocalTokenNotFoundError(OSError):
    pass


class HFValidationError(ValueError):
    pass
