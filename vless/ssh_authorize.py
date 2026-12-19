"""Single-use VPS worker. Runs without sudo as the confirmed SSH account."""
import base64
import fcntl
import json
import os
import pwd
import re
import stat
import sys
from contextlib import ExitStack


def _open(stack, path, flags, parent=None):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)
    stack.callback(os.close, fd)
    meta = os.fstat(fd)
    if meta.st_uid != os.geteuid() or meta.st_mode & 0o022:
        raise ValueError
    return fd


def authorize(home, blob):
    if not isinstance(blob, str) or not re.fullmatch(r"[a-zA-Z0-9+/]{68}", blob):
        raise ValueError
    raw = base64.b64decode(blob, validate=True)
    if len(raw) != 51 or not raw.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20"):
        raise ValueError
    with ExitStack() as stack:
        root = _open(stack, home, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.mkdir(".ssh", 0o700, dir_fd=root)
        except FileExistsError:
            pass
        folder = _open(stack, ".ssh", os.O_RDONLY | os.O_DIRECTORY, root)
        fd = _open(stack, "authorized_keys", os.O_RDWR | os.O_APPEND | os.O_CREAT, folder)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_size > 1024 * 1024:
            raise ValueError
        with os.fdopen(os.dup(fd), "rb") as stream:
            existing = stream.read(meta.st_size + 1)
        if len(existing) != meta.st_size:
            raise ValueError
        # A duplicate with existing command/source limits must keep those limits.
        if any(blob.encode() in line.split() for line in existing.splitlines()
               if not line.lstrip().startswith(b"#")):
            return False
        line = b"restrict ssh-ed25519 " + blob.encode() + b" udr-vless\n"
        if existing and not existing.endswith(b"\n"):
            line = b"\n" + line
        if os.write(fd, line) != len(line):
            raise OSError
        os.fsync(fd)
        os.fsync(folder)
        return True


def main():
    try:
        user, blob = sys.argv[1:]
        record = pwd.getpwuid(os.geteuid())
        if record.pw_name != user or not os.path.isabs(record.pw_dir):
            raise ValueError
        print(json.dumps({"added": authorize(record.pw_dir, blob)}))
    except (OSError, KeyError, ValueError):
        print(json.dumps({"error": "SSH_PUBLIC_KEY"}))


if __name__ == "__main__":
    main()
