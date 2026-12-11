"""Opt-in download comparison through one running Xray TUN. No speed test in the monitor."""
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import config

HOST = "speed.cloudflare.com"
MIB = 1024 * 1024
STREAMS = (2, 4, 8)
SIZES = (4, 8, 16, 32, 64)


def download(name, ip, size):
    # A separate curl process for each connection prevents HTTP/2 pooling.
    # Pin the IPv4 address across all samples and require certificate verification.
    if name not in config.NAMES:
        raise ValueError("Неизвестный туннель.")
    cmd = ["curl", "-q", "-4", "--interface", "if!" + name, "--noproxy", "*",
           "--resolve", "%s:443:%s" % (HOST, ip), "--http1.1", "--silent",
           "--max-time", "90", "--connect-timeout", "10", "--max-filesize", str(size),
           "--output", "/dev/null", "--write-out", "%{http_code} %{size_download}",
           "https://%s/__down?bytes=%d" % (HOST, size)]
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=95)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("Не удалось запустить или завершить запрос curl.") from None
    if result.returncode or result.stdout.split() != [b"200", str(size).encode()]:
        raise ValueError("Через %s не удалось полностью загрузить тестовые данные с %s. "
                         "Проверьте канал или уменьшите объём теста." % (name, HOST))


def snapshot(name):
    """Associate process CPU time with the same Xray process and settings throughout."""
    state = config.read(config.RUN / "state.json", {})
    pid = state.get("pids", {}).get(name)
    generation = (config.BASE / "config.json").stat().st_mtime_ns
    if (not pid or state.get("generation") != generation
            or not 0 <= time.monotonic() - state.get("stamp", -100) <= 25):
        raise ValueError("Нет свежих данных о %s. Проверьте status и повторите тест." % name)
    try:
        # /proc/pid/stat includes a parenthesized process name, possibly with spaces.
        fields = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
        identity = (pid, fields[19], generation)  # starttime (field 22) guards against PID reuse
        cpu = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
        return identity, cpu
    except (OSError, IndexError, ValueError):
        raise ValueError("Не удалось прочитать счётчики CPU Xray для " + name) from None


def run(role, streams=4, mib=16):
    if role not in config.ROLES or streams not in STREAMS or mib not in SIZES:
        raise ValueError("Проверьте канал, число соединений и объём теста.")
    name = config.NAMES[config.ROLES.index(role)]
    identity, _ = snapshot(name)
    ip = config.resolve(HOST)
    print("%s → %s. Два замера по %d МиБ, всего %d МиБ без учёта заголовков." %
          (name, HOST, mib, 2 * mib), flush=True)
    results = []
    samples = []
    total = mib * MIB
    with ThreadPoolExecutor(max_workers=streams) as pool:
        for count in (1, streams):
            before, cpu = snapshot(name)
            if before != identity:
                raise ValueError("Перед замером изменился туннель. Повторите тест.")
            start = time.monotonic()
            jobs = [pool.submit(download, name, ip, total // count) for _ in range(count)]
            for job in jobs:
                job.result()
            elapsed = time.monotonic() - start
            after, used = snapshot(name)
            if after != identity or used < cpu:
                raise ValueError("Во время замера изменился туннель. Повторите тест.")
            mbps = total * 8 / elapsed / 1e6
            results.append(mbps)
            samples.append(dict(streams=count, mbps=round(mbps, 2), seconds=round(elapsed, 2),
                                cpu=round(100 * (used - cpu) / elapsed, 1)))
            print("Соединений %d   %8.2f Мбит/с   %.2f с   CPU Xray на UDR %.1f%%" %
                  (count, mbps, elapsed, 100 * (used - cpu) / elapsed), flush=True)
    print("Отношение скоростей %.2f×. Загрузка одного ядра соответствует 100%% CPU." %
          (results[1] / results[0]))
    return dict(target=HOST, target_ip=ip, mib=mib, samples=samples, ratio=round(results[1] / results[0], 2))
