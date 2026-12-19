"""Read-only local versions for CLI and the admin panel, without network discovery."""
from pathlib import Path
import platform
import ssl

from . import config, core_release, package


def _version(path):
    try:
        version = package.read(path / "VERSION", 80).decode("ascii").strip()
        package.number(version)
        return version
    except (ValueError, OSError):
        return None


# Keep the release loaded by this process separate from the current files on disk.
RUNNING = _version(Path(__file__).resolve().parents[1])


def summary(base=config.BASE):
    # boot can itself load the panel through the upgrade validator. Defer
    # firmware's boot constants while preserving the original process version.
    from . import boot, core, firmware
    observed = firmware.status(base).get("observed") or firmware.versions()
    result = dict(panel=RUNNING, python=platform.python_version(), openssl=ssl.OPENSSL_VERSION.split()[1],
                  kernel=platform.release(), arch=platform.machine(), pinned=core_release.PIN,
                  os=observed["os"], network=observed["network"], app=None, installer=None, xray=None,
                  managed=None, verified=False)
    with core._lock(base / "install.lock", False):
        app = base / "app"
        result["app"] = _version(app)
        try:
            result["installer"] = package.header(package.read(app / "install.sh"))[0]
            package.verify(app)
            result["verified"] = True
        except (ValueError, OSError):
            pass
        try:
            current = boot.validate_binary(base)
            result.update(xray=current["version"], managed=current["managed"])
        except (ValueError, OSError, RuntimeError, RecursionError):
            pass
    return result
