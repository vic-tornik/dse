"""Filesystem primitives for publishing verified immutable development capsules."""
import os
from contextlib import contextmanager
from pathlib import Path

from .dcf import InvalidData, digest


def sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def write_file(path, data):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


@contextmanager
def exclusive_lock(path):
    """A local process lock released by the OS when its owner exits."""
    with path.open("a+b") as stream:
        if os.name == "nt":
            import msvcrt
            if stream.seek(0, os.SEEK_END) == 0:
                stream.write(b"0")
                stream.flush()
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


class LocalChunks:
    def __init__(self, directory: Path):
        self.directory = directory

    def get(self, index, size, expected):
        with (self.directory / f"{index:08x}.bin").open("rb") as stream:
            body = stream.read(size + 1)
        if len(body) != size or digest(body) != expected:
            raise InvalidData(f"Ciphertext integrity failure at chunk {index}")
        return body

    def put(self, index, body):
        expected = digest(body)
        write_file(self.directory / f"{index:08x}.bin", body)
        self.get(index, len(body), expected)
        return expected
