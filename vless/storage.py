"""Local storage checks for the application and Xray release workers."""
import errno
import shutil

MIB = 2 ** 20
STAGE = 85 * MIB
LOW = "Недостаточно места в /data. Проверьте df -h /data и df -i /data."
WRITE = "Не удалось записать файл обновления. Проверьте место и права записи в /data."
STAGING = "Для подготовки обновления нужно не менее 85 МиБ в /data. Проверьте df -h /data."
BACKUP = "Недостаточно места в /data для резервной копии и отката. Службы не останавливались."


class LocalError(ValueError):
    """Fixed messages safe to display in the CLI and panel."""


def message(error):
    if isinstance(error, LocalError) and str(error) in (LOW, WRITE, STAGING, BACKUP):
        return str(error)
    if isinstance(error, OSError):
        if error.errno in (errno.ENOSPC, errno.EDQUOT):
            return LOW
        if error.errno in (errno.EROFS, errno.EFBIG):
            return WRITE
    return None


def require(base, size, error):
    if shutil.disk_usage(base).free < size:
        raise LocalError(error)


def prepare(base, metadata=False):
    # Check metadata-only requests without requiring room for the archive and Xray.
    require(base, MIB if metadata else STAGE, LOW if metadata else STAGING)


def backup(base, entries):
    # Account for block rounding, directories, unit copies and atomic state files.
    total = MIB
    for path, directory in entries:
        size = 0 if directory else path.stat().st_size
        total += ((size + 4095) // 4096 + 1) * 4096
    require(base, total, BACKUP)
