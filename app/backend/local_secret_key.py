"""Persistent owner-only wrapping key for installations without an LND signer."""
import os
import stat
import tempfile
from pathlib import Path


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(path, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def load_key(path, *, existing_store=False):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise RuntimeError('The local Nostr key directory is invalid.')
    path.parent.chmod(0o700)
    if not path.exists():
        if existing_store:
            raise RuntimeError('The local Nostr encryption key is missing; restore it from the app backup.')
        fd, temporary = tempfile.mkstemp(prefix=".nostr-key-", dir=path.parent)
        try:
            with os.fdopen(fd, 'wb') as handle:
                handle.write(os.urandom(32))
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.link(temporary, path, follow_symlinks=False)
            except FileExistsError:
                pass
        finally:
            os.unlink(temporary)
            _fsync_directory(path.parent)
    try:
        fd = os.open(
            path,
            os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
        )
    except OSError as exc:
        raise RuntimeError('The local Nostr encryption key must be a regular file.') from exc
    try:
        info = os.fstat(fd)
        # A crash between link and unlink can leave a second owner-only
        # directory entry. Its contents are identical and safe to reuse.
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError('The local Nostr encryption key must be a private regular file.')
        if info.st_uid != os.geteuid():
            raise RuntimeError('The local Nostr encryption key has an unexpected owner.')
        os.fchmod(fd, 0o600)
        key = os.read(fd, 33)
    finally:
        os.close(fd)
    if len(key) != 32:
        raise RuntimeError('The local Nostr encryption key is invalid; restore the app backup.')
    return key
