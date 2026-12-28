"""Secret key files. Pure Python on purpose: settings.py imports this before Django is configured."""
import os
import stat
import tempfile
from pathlib import Path


def _strip_controls_and_validate(data, path):
    if not data:
        raise ValueError(f"Key file {path} is empty")
    return data


def load_or_create_key(path, make):
    """Read a secret from disk, creating it atomically with owner-only permissions on first start."""
    path = Path(path)
    if path.is_symlink():
        raise ValueError(f"Refusing to follow symlink for key file: {path}")
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        key_bytes = make()
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(key_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            # Publish without overwriting: vault (web) and vault-syslog import the settings at the same time on
            # first start. "exists? then replace" let the slower process overwrite the key the faster one was
            # already using (device passwords encrypted with it became unreadable). link() fails when the file
            # exists, so exactly one key wins and every process reads that one below.
            try:
                os.link(tmp_name, path)
            except FileExistsError:
                pass
            except OSError:                        # file system without hard links: atomic 0600 create instead
                try:
                    out_fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    pass
                else:
                    with os.fdopen(out_fd, "wb") as stream:
                        stream.write(key_bytes)
                        stream.flush()
                        os.fsync(stream.fileno())
            os.unlink(tmp_name)
        except Exception:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
            raise
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    elif os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
    raw = path.read_bytes()
    if not raw:
        import time
        for _ in range(10):
            time.sleep(0.05)
            raw = path.read_bytes()
            if raw:
                break
    return _strip_controls_and_validate(raw, path)
