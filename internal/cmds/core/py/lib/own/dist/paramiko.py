"""An SSH client that gets as far as the banner of the server."""
import os
import socket

from _num import _unknown, _version

__version__ = _version("paramiko") or "4.0.0"


class SSHException(Exception):
    pass


class AuthenticationException(SSHException):
    pass


class PasswordRequiredException(AuthenticationException):
    pass


class BadHostKeyException(SSHException):
    pass


class ChannelException(SSHException):
    pass


class NoValidConnectionsError(OSError):
    def __init__(self, errors):
        hosts = [h for h, _ in errors]
        super().__init__(None, f"Unable to connect to port {hosts[0][1]} on {' or '.join(h[0] for h in hosts)}")
        self.errors = errors


for _c in (SSHException, AuthenticationException, PasswordRequiredException, BadHostKeyException, ChannelException):
    _c.__module__ = "paramiko.ssh_exception"
NoValidConnectionsError.__module__ = "paramiko.ssh_exception"


class MissingHostKeyPolicy:
    def missing_host_key(self, client, hostname, key):
        pass


class AutoAddPolicy(MissingHostKeyPolicy):
    pass


class RejectPolicy(MissingHostKeyPolicy):
    pass


class WarningPolicy(MissingHostKeyPolicy):
    pass


class PKey:
    @classmethod
    def from_private_key_file(cls, filename, password=None):
        with open(filename) as f:
            return cls.from_private_key(f)

    @classmethod
    def from_private_key(cls, f, password=None):
        text = f.read()
        if "PRIVATE KEY-----" not in text:
            raise SSHException("not a valid private key file")
        k = cls()
        k._text = text
        return k


class RSAKey(PKey):
    pass


class Ed25519Key(PKey):
    pass


class ECDSAKey(PKey):
    pass


class SSHClient:
    def __init__(self):
        self._sock = None

    def set_missing_host_key_policy(self, policy):
        pass

    def load_system_host_keys(self, filename=None):
        pass

    load_host_keys = load_system_host_keys

    def connect(self, hostname, port=22, username=None, password=None, pkey=None, key_filename=None, timeout=None, banner_timeout=15, look_for_keys=True, allow_agent=True, **kw):
        errors = []
        for family, kind, proto, _, at in socket.getaddrinfo(hostname, port, 0, socket.SOCK_STREAM):
            s = socket.socket(family, kind, proto)
            s.settimeout(timeout)
            try:
                s.connect(at)
                break
            except ConnectionRefusedError as e:
                errors.append((at, e))
            except OSError as e:
                if e.errno != 113:
                    raise
                errors.append((at, e))
        else:
            raise NoValidConnectionsError(errors)
        try:
            s.settimeout(banner_timeout)
            s.sendall(b"SSH-2.0-paramiko_%s\r\n" % __version__.encode())
            line = s.recv(255)
        except OSError:
            line = b""
        finally:
            s.close()
        _unknown(f"paramiko to {username or os.environ.get('USER', 'root')}@{hostname}:{port} with {password!r}")
        if not line.startswith(b"SSH-"):
            raise SSHException("Error reading SSH protocol banner")
        raise SSHException("No existing session")

    def exec_command(self, command, **kw):
        raise AttributeError("'NoneType' object has no attribute 'open_session'")

    open_sftp = invoke_shell = exec_command

    def get_transport(self):
        return None

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


class Transport:
    def __init__(self, sock):
        host, port = sock if isinstance(sock, tuple) else sock.split(":")
        try:
            socket.create_connection((host, int(port)), 15).close()
        except OSError as e:
            raise SSHException(f"Unable to connect to {host}: {e}") from None

    def connect(self, hostkey=None, username="", password=None, pkey=None):
        _unknown(f"paramiko as {username} with {password!r}")
        raise SSHException("Error reading SSH protocol banner")

    def close(self):
        pass


def __getattr__(name):
    if name in ("ssh_exception", "client"):
        import sys
        return sys.modules[__name__]
    if not name.startswith("__"):
        _unknown("paramiko." + name)
    raise AttributeError(f"module 'paramiko' has no attribute '{name}'")
