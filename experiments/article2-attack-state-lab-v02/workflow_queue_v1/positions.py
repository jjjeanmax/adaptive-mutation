"""Ordinary Linux directory traversal and block reading on an owned fixture."""
import ctypes
import os
import platform
from pathlib import Path


LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.fdopendir.argtypes = [ctypes.c_int]
LIBC.fdopendir.restype = ctypes.c_void_p
LIBC.readdir.argtypes = [ctypes.c_void_p]
LIBC.readdir.restype = ctypes.c_void_p
LIBC.closedir.argtypes = [ctypes.c_void_p]
LIBC.closedir.restype = ctypes.c_int


class Dirent(ctypes.Structure):
    """Linux x86_64 glibc struct dirent header and beginning of its name."""
    _fields_ = [("inode", ctypes.c_ulong), ("position", ctypes.c_long),
                ("length", ctypes.c_ushort), ("kind", ctypes.c_ubyte),
                ("name", ctypes.c_char * 1)]


class Reading:
    def __init__(self, path, directory):
        self.fd = os.open(path, os.O_RDONLY | (os.O_DIRECTORY if directory else 0))
        self.stream = None
        if directory:
            self.stream = LIBC.fdopendir(self.fd)
            if not self.stream:
                err = ctypes.get_errno()
                os.close(self.fd)
                raise OSError(err, os.strerror(err))

    def page(self):
        if self.stream:
            if platform.machine() != "x86_64" or Dirent.name.offset != 19:
                raise ValueError("unqualified dirent ABI")
            names = []
            while len(names) < 2:
                record = LIBC.readdir(self.stream)
                if not record:
                    raise ValueError("directory page ended early")
                name = ctypes.string_at(record + Dirent.name.offset)
                if name not in (b".", b".."):
                    names.append(name)
            return names
        elif len(os.read(self.fd, 64)) != 64:
            raise ValueError("short block")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.stream:
            if LIBC.closedir(self.stream) != 0:
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err))
        else:
            os.close(self.fd)


def fdinfo(pid, fd):
    fields = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/fdinfo/{fd}").read_text().splitlines())
    return int(fields["pos"]), int(fields["ino"])
