"""Files that grow, in a folder or on an FTP server."""

import fnmatch
import ftplib
import hashlib
import io
import logging
import ssl
from pathlib import Path
from typing import Any

from pydantic import Field

from app.siem.inputs.base import (
    Common,
    ErrorKind,
    Fetched,
    Host,
    Input,
    InputError,
    SecretName,
    Setup,
    first_line,
    register,
)
from app.siem.pipeline import split_body

logger = logging.getLogger("inputs")


class _Files(Input):
    """Reads files that grow. The position holds how far each one was read, and how it began, so
    that a rotated file is read from its start again."""

    MAX_BYTES = 4 * 1024 * 1024

    def _list(self) -> list[tuple[str, int]]:
        raise NotImplementedError

    def _read(self, name: str, offset: int, size: int) -> bytes:
        raise NotImplementedError

    def fetch(self, position: dict[str, Any]) -> Fetched:
        files: dict[str, Any] = dict(position.get("files", {}))
        listed = self._list()
        for name, size in listed:
            offset, start = files.get(name, [0, ""])
            if size < offset or (offset and self._start(name, offset) != start):
                offset = 0
            if size == offset:
                continue
            data = self._read(name, offset, self.MAX_BYTES)
            complete = data.rfind(b"\n") + 1
            if not complete:
                if len(data) < self.MAX_BYTES:
                    continue  # the last line is still being written
                complete = len(data)
            files[name] = [offset + complete, self._start(name, offset + complete)]
            names = {n for n, _ in listed}
            files = {n: v for n, v in files.items() if n in names}
            return Fetched(split_body(data[:complete]), {"files": files}, more=True)
        return Fetched([], {"files": files})

    def _start(self, name: str, already_read: int) -> str:
        """Covers only what was read before, because the rest of a short file still changes."""
        beginning = self._read(name, 0, min(already_read, 1024))
        return hashlib.sha256(beginning).hexdigest()[:16]


@register
class FolderInput(_Files):
    kind, title = "folder", "Files in a folder, for example an NFS mount"

    class Settings(Common):
        folder: str = Field(default="", max_length=200, pattern=r"^[A-Za-z0-9_./ -]*$")
        pattern: str = Field(default="*.log", max_length=100, pattern=r"^[A-Za-z0-9_.*?\[\] -]+$")

    def _path(self) -> Path:
        base = (self.setup.folder / self.setup.tenant).resolve()
        path: Path = (base / self.s.folder).resolve()
        if not path.is_relative_to(base):
            raise InputError(
                "The folder has to be inside the import folder of the tenant.", "config"
            )
        if not path.is_dir():
            raise InputError(
                f"The folder import/{self.setup.tenant}/{self.s.folder} does not exist.",
                "config",
            )
        return path

    def _list(self) -> list[tuple[str, int]]:
        found = [p for p in self._path().glob(self.s.pattern) if p.is_file() and not p.is_symlink()]
        return [(p.name, p.stat().st_size) for p in sorted(found, key=lambda p: p.stat().st_mtime)]

    def _read(self, name: str, offset: int, size: int) -> bytes:
        with (self._path() / name).open("rb") as file:
            file.seek(offset)
            return file.read(size)


@register
class FtpInput(_Files):
    kind, title = "ftp", "FTP and FTPS"

    class Settings(Common):
        host: Host
        port: int = Field(default=21, ge=1, le=65535)
        username: str = Field(default="anonymous", max_length=100)
        password_file: SecretName = ""
        folder: str = Field(default="/", max_length=300, pattern=r"^[A-Za-z0-9_./ -]+$")
        pattern: str = Field(default="*.log", max_length=100, pattern=r"^[A-Za-z0-9_.*?\[\] -]+$")
        use_tls: bool = True

    def __init__(self, settings: Any, setup: Setup) -> None:
        super().__init__(settings, setup)
        self._ftp: ftplib.FTP | None = None

    def fetch(self, position: dict[str, Any]) -> Fetched:
        try:
            self._connect()
            return super().fetch(position)
        except (ftplib.Error, OSError, EOFError) as exc:
            text = first_line(exc)
            kind: ErrorKind = (
                "auth"
                if text.startswith("530")
                else "network"
                if isinstance(exc, OSError)
                else "api"
            )
            raise InputError(f"FTP: {type(exc).__name__}: {text}", kind) from exc
        finally:
            self.close()

    def _connect(self) -> None:
        s = self.s
        ftp: ftplib.FTP
        if s.use_tls:
            ftp = ftplib.FTP_TLS(  # noqa: S321  # encrypted
                context=ssl.create_default_context(), timeout=20
            )
        else:
            ftp = ftplib.FTP(timeout=20)  # noqa: S321  # some devices offer nothing else
        ftp.connect(s.host, s.port)
        ftp.login(s.username, self.setup.secret(s.password_file))
        if isinstance(ftp, ftplib.FTP_TLS):
            ftp.prot_p()
        ftp.cwd(s.folder)
        self._ftp = ftp

    def _list(self) -> list[tuple[str, int]]:
        assert self._ftp is not None  # noqa: S101
        names = [
            n for n in self._ftp.nlst() if fnmatch.fnmatch(n.rsplit("/", 1)[-1], self.s.pattern)
        ]
        self._ftp.voidcmd("TYPE I")  # listing names switched to text
        return [(n, self._ftp.size(n) or 0) for n in sorted(names)[:1000]]

    def _read(self, name: str, offset: int, size: int) -> bytes:
        assert self._ftp is not None  # noqa: S101
        out = io.BytesIO()
        with self._ftp.transfercmd(f"RETR {name}", rest=offset or None) as connection:
            while out.tell() < size and (chunk := connection.recv(min(65_536, size - out.tell()))):
                out.write(chunk)
        try:
            self._ftp.voidresp()
        except ftplib.Error:
            logger.debug("ftp_transfer_cut")  # expected when only the start was read
        return out.getvalue()

    def close(self) -> None:
        if self._ftp:
            self._ftp.close()
            self._ftp = None
