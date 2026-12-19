"""Opt-in OpenSSH key-only policy for a managed Debian / Ubuntu VPS.

Sent over the already pinned SSH connection. No arguments contain passwords,
key material, locations or shell commands supplied by the operator.
"""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

CONFIG = Path("/etc/ssh/sshd_config")
FOLDER = CONFIG.with_name("sshd_config.d")
TARGET = FOLDER / "00-udr-vless-key-only.conf"
RUN = Path("/run")
SSHD = "/usr/sbin/sshd"
UNIT = "ssh.service"
TIMEOUT = 180
FINAL = (b"# UDR-VLESS key-only v1\n"
         b"PubkeyAuthentication yes\n"
         b"PasswordAuthentication no\n"
         b"KbdInteractiveAuthentication no\n"
         b"AuthenticationMethods publickey\n")

# This timer survives loss of the client. A reboot also drops the only
# active directives of an unconfirmed trial, since they are stored in /run.
# Never roll back an already committed file, a new attempt or a manual edit.
WATCHDOG = r"""
import fcntl, hashlib, os, stat, subprocess, sys
from pathlib import Path
lock, target, trial, expected = sys.argv[1:]
def owned(path):
    if not os.path.lexists(path):
        return False
    s = path.lstat()
    return stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and not (s.st_mode & 0o022) and s.st_size <= 4096
with open(lock, 'a') as fd:
    fcntl.flock(fd, fcntl.LOCK_EX)
    path, source = Path(target), Path(trial)
    if owned(path) and hashlib.sha256(path.read_bytes()).hexdigest() == expected:
        path.unlink()
        if owned(source):
            source.unlink()
        subprocess.run(['/usr/sbin/sshd', '-t'], check=True, timeout=12)
        subprocess.run(['/usr/bin/systemctl', 'reload', 'ssh.service'], check=True, timeout=20)
"""


class PolicyError(Exception):
    """Report only fixed error codes to the router."""


def command(*args, error="SSH_POLICY"):
    try:
        job = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
                             env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        raise PolicyError(error) from None
    if job.returncode:
        raise PolicyError(error)
    return job.stdout


def _trusted(path, *, folder=False):
    mode = path.lstat()
    if (mode.st_uid != os.geteuid() or mode.st_mode & 0o022
            or not (stat.S_ISDIR(mode.st_mode) if folder else
                    stat.S_ISREG(mode.st_mode) and mode.st_nlink == 1 and mode.st_size <= 262144)):
        raise PolicyError("SSH_UNSUPPORTED")


def _platform():
    if (os.geteuid() != 0 or not (RUN / "systemd/system").is_dir()
            or Path("/data/unifi-core").exists() or Path("/data/unifi").exists()
            or not re.search(r'^ID="?(debian|ubuntu)"?$', Path("/etc/os-release").read_text(), re.MULTILINE)):
        raise PolicyError("SYSTEM")
    _trusted(RUN, folder=True)
    _trusted(CONFIG.parent, folder=True)
    _trusted(FOLDER, folder=True)
    # Verify the running listener uses the system config and no -o/-f overrides.
    pid = command("/usr/bin/systemctl", "show", "-p", "MainPID", "--value", UNIT).strip()
    if not re.fullmatch(rb"[1-9][0-9]{0,8}", pid):
        raise PolicyError("SSH_UNSUPPORTED")
    proc = Path("/proc") / pid.decode("ascii")
    cmd = (proc / "cmdline").read_bytes().replace(b"\0", b" ").strip()
    if (os.readlink(proc / "exe") != SSHD or not re.fullmatch(
            rb"(?:sshd: )?/usr/sbin/sshd -D(?: \[listener\](?: [0-9]+ of [0-9]+-[0-9]+ startups)?)?", cmd)):
        raise PolicyError("SSH_UNSUPPORTED")


def _fingerprint(port):
    """Bind preview to this boot, port and every external SSH configuration file."""
    entries = sorted(p for p in FOLDER.glob("*.conf") if p != TARGET)
    if len(entries) > 128:
        raise PolicyError("SSH_UNSUPPORTED")
    digest = hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes() + str(port).encode())
    includes = 0
    for path in [CONFIG, *entries]:
        _trusted(path)
        raw = path.read_bytes()
        digest.update(os.fsencode(path) + b"\0" + hashlib.sha256(raw).digest())
        for line in raw.decode("utf-8").splitlines():
            item = line.partition("#")[0].strip()
            if re.match(r"(?i)^match(?:\s|=|$)", item):
                raise PolicyError("SSH_UNSUPPORTED")
            if re.match(r"(?i)^include(?:\s|=|$)", item):
                if path != CONFIG or item.split()[1:] != [str(FOLDER / "*.conf")]:
                    raise PolicyError("SSH_UNSUPPORTED")
                includes += 1
    if includes != 1:
        raise PolicyError("SSH_UNSUPPORTED")
    return digest.hexdigest()


def _effective(port, ticket):
    command(SSHD, "-t")
    values = {}
    for line in command(SSHD, "-T").decode().splitlines():
        key, _, value = line.partition(" ")
        values.setdefault(key, []).append(value)
    # Do not silently relax multi-factor requirements or enable public keys
    # where an administrator explicitly disabled them.
    if (values.get("port") != [str(port)] or values.get("pubkeyauthentication") != ["yes"]
            or values.get("permitemptypasswords") != ["no"]
            or values.get("authenticationmethods") not in (["any"], ["publickey"])
            or any(values.get(k) not in (["yes"], ["no"]) for k in (
                "passwordauthentication", "kbdinteractiveauthentication"))):
        raise PolicyError("SSH_UNSUPPORTED")
    password = values["passwordauthentication"] == ["yes"]
    interactive = values["kbdinteractiveauthentication"] == ["yes"]
    strict = not password and not interactive and values["authenticationmethods"] == ["publickey"]
    return dict(ssh_port=port, ticket=ticket, password=password, interactive=interactive, key_only=strict)


def _timer(nonce):
    return "udr-vless-ssh-rollback-" + nonce


def _lock():
    return RUN / "udr-vless-ssh-policy.lock"


def _arm(nonce, source, marker):
    unit = _timer(nonce)
    command("/usr/bin/systemd-run", "--quiet", "--collect", "--unit=" + unit,
            "--on-active=" + str(TIMEOUT) + "s", "--timer-property=AccuracySec=1s",
            "/usr/bin/python3", "-I", "-c", WATCHDOG, str(_lock()), str(TARGET),
            str(source), hashlib.sha256(marker).hexdigest(), error="WATCHDOG")
    _armed(nonce)


def _armed(nonce):
    command("/usr/bin/systemctl", "is-active", "--quiet", _timer(nonce) + ".timer", error="WATCHDOG")


def _reload():
    command(SSHD, "-t")
    command("/usr/bin/systemctl", "reload", UNIT)
    command("/usr/bin/systemctl", "is-active", "--quiet", UNIT)


def _read(path):
    if not os.path.lexists(path):
        return b""
    _trusted(path)
    return path.read_bytes()


def _install(data, *, replace=None):
    with tempfile.NamedTemporaryFile(dir=FOLDER, prefix=".udr-vless-", delete=False) as out:
        stage = Path(out.name)
        try:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
            if replace is None:
                os.link(stage, TARGET)
            elif _read(TARGET) == replace:
                os.replace(stage, TARGET)
            else:
                raise PolicyError("SSH_CHANGED")
        finally:
            stage.unlink(missing_ok=True)


def _prefix(ticket, source):
    return b"# UDR-VLESS trial " + ticket.encode("ascii") + b"\nInclude " + os.fsencode(source) + b"\n"


def _start(nonce, ticket, port):
    source = RUN / ("udr-vless-key-" + nonce + ".conf")
    prefix = _prefix(ticket, source)
    marker = prefix + b"# until %d\n" % (time.monotonic() + TIMEOUT)
    with source.open("xb") as stream:
        stream.write(FINAL)
    try:
        _arm(nonce, source, marker)
        if ticket != _fingerprint(port):
            raise PolicyError("SSH_CHANGED")
        _install(marker)
        report = _effective(port, ticket)
        if not report["key_only"]:
            raise PolicyError("SSH_UNSUPPORTED")
        _reload()
        return report
    except BaseException:
        # A missing Include matches no files. Keep the timer and marker if
        # reload fails, so the independent watchdog can retry.
        source.unlink(missing_ok=True)
        if _read(TARGET) == marker:
            _reload()
            if _read(TARGET) == marker:
                TARGET.unlink()
        raise


def _commit(nonce, ticket, port, marker):
    source = RUN / ("udr-vless-key-" + nonce + ".conf")
    prefix = _prefix(ticket, source)
    expiry = re.fullmatch(rb"# until ([0-9]{1,14})\n", marker[len(prefix):])
    if not marker.startswith(prefix) or not expiry or _read(source) != FINAL:
        raise PolicyError("SSH_CHANGED")
    _armed(nonce)
    report = _effective(port, ticket)
    if (not report["key_only"] or ticket != _fingerprint(port)
            or time.monotonic() + 10 >= int(expiry.group(1))):
        raise PolicyError("SSH_CHANGED")
    # Replace Include with exactly the directives already validated by the
    # fresh second connection. No second reload or new policy is needed.
    _install(FINAL, replace=marker)
    source.unlink(missing_ok=True)
    with contextlib.suppress(PolicyError):
        command("/usr/bin/systemctl", "stop", _timer(nonce) + ".timer")
    return report


def run(args):
    if len(args) != 5:
        raise PolicyError("SSH_POLICY")
    action, port, nonce, expected, actual = args
    if not re.fullmatch("[1-9][0-9]{0,4}", port) or port != actual or int(port) > 65535:
        raise PolicyError("PROTECT_PORT")
    if action == "ssh-check":
        if nonce != "-" or expected != "-":
            raise PolicyError("SSH_POLICY")
    elif (action not in ("ssh-begin", "ssh-confirm") or not re.fullmatch("[0-9a-f]{32}", nonce)
          or not re.fullmatch("[0-9a-f]{64}", expected)):
        raise PolicyError("SSH_POLICY")
    _platform()
    with _lock().open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ticket = _fingerprint(port)
        marker = _read(TARGET)
        if action != "ssh-check" and expected != ticket:
            raise PolicyError("SSH_CHANGED")
        if action == "ssh-confirm":
            return _commit(nonce, ticket, port, marker)
        if os.path.lexists(TARGET) and marker != FINAL:
            raise PolicyError("SSH_CONFLICT")
        report = _effective(port, ticket)
        if action == "ssh-check":
            return report
        if marker or report["key_only"]:
            raise PolicyError("SSH_CHANGED")
        return _start(nonce, ticket, port)


def main():
    os.umask(0o077)
    try:
        report = run(sys.argv[1:])
    except PolicyError as exc:
        print(json.dumps({"error": str(exc)}))
        return 1
    except Exception:
        print('{"error":"SSH_POLICY"}')
        return 1
    print(json.dumps({"ssh": report}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
