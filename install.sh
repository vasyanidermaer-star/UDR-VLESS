#!/bin/bash
# UDR-VLESS. Check install.sh.sha256 against the expected release before running.
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C.UTF-8
BASE=/data/udr-vless
UNITS=/etc/systemd/system
REPO=vasyanidermaer-star/UDR-VLESS
VERSION=1.6.0-rc.99
MANIFEST=d4f5d80e31fa6f41f6cb626a86de123f3c7289bea46e4c534d2c66f9108fec53
TMP=""
die() { echo "Ошибка. $*" >&2; exit 1; }
trap 'if [[ -n "$TMP" ]]; then rm -rf -- "$TMP"; fi' EXIT

# Only installer downloads use this proxy. Do not write it into service configuration.
INSTALL_PROXY="${UDR_VLESS_PROXY:-}"
PROXY_ARGS=()
INSTALL_ARGS=()

parse_proxy() {
    local chosen=0 value
    INSTALL_ARGS=()
    while (( $# )); do
        case "$1" in
            --proxy|--socks5|--proxy=*|--socks5=*)
                (( chosen == 0 )) || die "Укажите прокси только один раз."
                chosen=1
                case "$1" in
                    *=*) value="${1#*=}" ;;
                    *) [[ $# -ge 2 && "$2" != --* ]] || die "Укажите адрес SOCKS5."
                       value="$2" ;;
                esac
                [[ -n "$value" ]] || die "Пустой адрес SOCKS5."
                case "$1" in
                    --socks5|--socks5=*) INSTALL_PROXY="socks5h://$value" ;;
                    *) INSTALL_PROXY="$value" ;;
                esac
                case "$1" in *=*) shift ;; *) shift 2 ;; esac ;;
            *) INSTALL_ARGS+=("$1"); shift ;;
        esac
    done
    PROXY_ARGS=()
    if [[ -n "$INSTALL_PROXY" ]]; then
        case "$INSTALL_PROXY" in
            socks5://?*|socks5h://?*) ;;
            *) die "Прокси должен иметь вид socks5h://host:port или socks5://host:port." ;;
        esac
        [[ ! "$INSTALL_PROXY" =~ [[:space:][:cntrl:]] ]] || die "Недопустимый адрес прокси."
        # An explicit proxy must override any NO_PROXY rules.
        PROXY_ARGS=(--proxy "$INSTALL_PROXY" --noproxy "")
    fi
}

check_space() {
    [[ $(df -Pk "$BASE" | awk 'NR==2 {print $4}') -ge 153600 ]] ||
        die "Для подготовки обновления нужно не менее 150 МиБ в /data. Проверьте df -h /data."
}

download() {
    local status
    local -a retries=(--retry 3 --retry-max-time 600)
    # Older curl versions lack --retry-all-errors. Preserve compatibility.
    if [[ "$(curl -q --help all 2>/dev/null)" == *--retry-all-errors* ]]; then
        retries+=(--retry-all-errors)
    fi
    curl -q -fSsL --proto '=https' --proto-redir '=https' "${retries[@]}" \
        --connect-timeout 12 --max-time 240 "${PROXY_ARGS[@]}" "$1" -o "$2" || {
        status=$?
        [[ $status != 23 ]] || die "Не удалось записать файл обновления. Проверьте место и права записи в /data."
        die "Загрузка не удалась. Проверьте SOCKS5 или используйте локальный архив Xray (XRAY_ZIP)."
    }
}

verify_kit() {
    (cd "$1" && echo "$MANIFEST  SHA256SUMS" | sha256sum --status -c - &&
        sha256sum --status -c SHA256SUMS) || die "Файлы UDR-VLESS не прошли проверку SHA-256."
}

# The downloaded installer pins the manifest. Copy only its regular files,
# never links, permissions or unlisted repository content, from GitHub.
fetch_kit() {
    echo "Загрузка UDR-VLESS $VERSION из main"
    download "https://codeload.github.com/$REPO/tar.gz/refs/heads/main" "$TMP/kit.tar.gz"
    mkdir "$TMP/src"
    /usr/bin/python3 -IB - "$TMP" "$MANIFEST" "${BASH_SOURCE[0]}" <<'PY'
import hashlib, os, re, sys, tarfile
from pathlib import Path

root = Path(sys.argv[1])
target = root / "src"
limit = 2 ** 20
try:
    if (root / "kit.tar.gz").stat().st_size > 32 * limit:
        raise ValueError
    with tarfile.open(root / "kit.tar.gz", "r:gz") as archive:
        files = {}
        total = 0
        for item in archive:
            total += item.size
            if total > 96 * limit or len(files) > 2048:
                raise ValueError
            if item.isdir():
                continue
            prefix, sep, name = item.name.partition("/")
            if not (item.isreg() and sep and prefix == "UDR-VLESS-main" and name not in files):
                raise ValueError
            files[name] = item

        def copy(name, expected):
            entry = files[name]
            if not 0 <= entry.size <= 24 * limit:
                raise ValueError
            data = archive.extractfile(entry).read(entry.size + 1)
            if len(data) != entry.size or hashlib.sha256(data).hexdigest() != expected:
                raise ValueError
            path = target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as file:
                file.write(data)
            return data

        manifest = copy("SHA256SUMS", sys.argv[2])
        copy("install.sh", hashlib.sha256(Path(sys.argv[3]).read_bytes()).hexdigest())
        for line in manifest.decode("ascii").splitlines():
            checksum, _, name = line.partition("  ")
            if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*(?:/[a-zA-Z0-9_][a-zA-Z0-9_.-]*)*", name):
                raise ValueError
            copy(name, checksum)
        machine = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[os.uname().machine]
        for binary in ("nexus-", "connect-"):
            (target / "vless" / (binary + machine)).chmod(0o700)
except (OSError, EOFError, ValueError, KeyError, tarfile.TarError):
    sys.exit("Не удалось проверить архив main. Возьмите актуальную команду установки из README.")
PY
    KIT="$TMP/src"
}

get_core() {
    local file hash
    case "$(uname -m)" in
        aarch64|arm64) file=Xray-linux-arm64-v8a.zip; hash=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
        x86_64|amd64) file=Xray-linux-64.zip; hash=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
        *) die "Для UDR нужна платформа ARM64. Для тестов также доступна x86-64." ;;
    esac
    if [[ -n "${XRAY_ZIP:-}" ]]; then
        cp -- "$XRAY_ZIP" "$TMP/xray.zip"
    else
        echo "Загрузка Xray 26.11.9 ($file)"
        download "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/$file" "$TMP/xray.zip"
    fi
    echo "$hash  $TMP/xray.zip" | sha256sum --status -c - || die "Неверная контрольная сумма Xray."
    /usr/bin/python3 -I - "$TMP/xray.zip" "$TMP/xray" <<'PY'
import shutil, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z, z.open("xray") as src, open(sys.argv[2], "wb") as dst:
    shutil.copyfileobj(src, dst)
PY
    chmod 700 "$TMP/xray"
    "$TMP/xray" version | grep '^Xray 26\.11\.9 ' || die "Не запускается Xray."
}

register_services() {
    /usr/bin/python3 -X utf8 -IB "$BASE/app/vless/boot.py" "$BASE" "$UNITS" vacant || return 1
    install -m 644 "$BASE"/app/systemd/*.service "$UNITS/" || return 1
    systemctl daemon-reload || return 1
    systemctl enable udr-vless || return 1
    systemctl restart udr-vless || return 1
    if [[ -s "$BASE/web.json" ]]; then
        systemctl enable udr-vless-web || return 1
        systemctl restart udr-vless-web || return 1
    fi
    sleep 2 || return 1
    /usr/bin/python3 -X utf8 -IB "$BASE/app/vless/boot.py" "$BASE" "$UNITS" link
}

uninstall() {
    [[ $EUID == 0 ]] || die "Запустите по SSH от root на UDR."
    [[ ! -L "$BASE" && ! -L "$BASE/app" && ! -L "$BASE/app/vless" &&
       -f "$BASE/app/vless/uninstall.py" && ! -L "$BASE/app/vless/uninstall.py" &&
       -f "$BASE/install.lock" && ! -L "$BASE/install.lock" ]] ||
        die "Нужна установленная версия UDR-VLESS с проверкой удаления."
    exec 9<"$BASE/install.lock"
    flock -n 9 || die "Установка или обслуживание уже выполняется."
    exec /usr/bin/python3 -X utf8 -IB "$BASE/app/vless/uninstall.py" "$@"
}

parse_proxy "$@"
set -- "${INSTALL_ARGS[@]}"
case "${1:-}" in
    --help|-h)
        echo 'bash install.sh [--rail wgcltN] [--web LAN_IP] [--port 4443] [--vps] [--single]'
        echo 'bash install.sh --update | --rail-file | --restore | --verify'
        echo 'bash install.sh --uninstall [--dry-run]'
        echo 'bash install.sh --purge [--include-archives] [--dry-run | --confirm КОД]'
        echo 'bash install.sh --dry-run [--rail wgcltN] [--web LAN_IP]'
        echo 'bash install.sh --self-update --sha256 SHA256 [--channel stable|candidate|beta|branch] [--branch NAME] [--commit SHA] [--via auto|tunnel|direct]'
        echo 'Повторный запуск без параметров в терминале открывает меню установленного комплекта.'
        echo 'Экран root при входе по SSH включается опциями --ssh-login summary|dashboard [--quiet-login].'
        echo 'Для новой установки можно указать --record FILE или --answers FILE [--secrets FILE].'
        echo 'Дополнительно: --socks5 HOST:PORT или --proxy socks5h://HOST:PORT (DNS через прокси)'
        echo 'Можно задать UDR_VLESS_PROXY=socks5h://HOST:PORT; обычные curl proxy-переменные тоже поддерживаются.'
        exit 0 ;;
    --uninstall|--purge) uninstall "$@" ;;
    --self-update)
        [[ $EUID == 0 && -x "$BASE/udr-vless" && -e "$BASE/app/vless/updates.py" ]] ||
            die "Сначала установите UDR-VLESS с поддержкой встроенного обновления."
        [[ -z "$INSTALL_PROXY" ]] || die "Для встроенного обновления выберите --via tunnel или используйте локальный архив."
        shift
        exec "$BASE/udr-vless" update apply "$@" ;;
    --dry-run|--validate-only)
        [[ $EUID == 0 ]] || die "Запустите проверку по SSH от root на UDR."
        KIT=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
        [[ -s "$KIT/SHA256SUMS" ]] || die "Выполните проверку из распакованного архива."
        verify_kit "$KIT"
        /usr/bin/python3 -X utf8 -IB "$KIT/ctl.py" setup "$@"
        exit 0 ;;
    --verify)
        verify_kit "$(dirname -- "${BASH_SOURCE[0]}")"
        echo "Контрольные суммы UDR-VLESS совпадают."
        exit 0 ;;
esac
for option in "$@"; do
    [[ "$option" != --dry-run && "$option" != --validate-only ]] || die "Для предварительной проверки укажите --dry-run первым аргументом."
done
[[ $EUID == 0 ]] || die "Запустите по SSH от root на UDR."
[[ -d /data && -d /run/systemd/system && -c /dev/net/tun ]] || die "Нужны UniFi OS с /data, systemd и /dev/net/tun."
[[ ! -L "$BASE" ]] || die "$BASE не должен быть ссылкой."
install -d -m 700 "$BASE"
exec 9>"$BASE/install.lock"
flock -n 9 || die "Установщик уже работает."
if [[ -e "$BASE/xray-pending.json" || -L "$BASE/xray-pending.json" ]]; then
    die "Прервано обновление Xray. Сначала выполните $BASE/udr-vless xray recover."
fi
case "${1:-}" in
    --update)
        [[ $# == 1 ]] || die "Для обновления используйте только --update (и необязательный прокси)."
        [[ -s "$BASE/config.json" && -x "$BASE/xray" && -d "$BASE/app" && -x "$BASE/udr-vless" ]] ||
            die "Нет полной установленной версии UDR-VLESS." ;;
    --restore|--boot-restore)
        [[ $# == 1 ]] || die "Для восстановления используйте только --restore."
        [[ -s "$BASE/config.json" && -x "$BASE/xray" ]] || die "Сначала запустите обычную установку."
        mode=manual
        if [[ "$1" == --boot-restore ]]; then mode=boot; fi
        /usr/bin/python3 -X utf8 -IB "$BASE/app/vless/boot.py" "$BASE" "$UNITS" "$mode"
        exit 0 ;;
    --rail-file) ;;
    *)
        if [[ -e "$BASE/config.json" || -L "$BASE/config.json" ]]; then
            if [[ $# == 0 && -t 0 && -t 1 && -s "$BASE/config.json" && ! -L "$BASE/config.json" &&
                  -x "$BASE/udr-vless" && ! -L "$BASE/udr-vless" && ! -L "$BASE/app" && ! -L "$BASE/app/vless" &&
                  -f "$BASE/app/vless/menu.py" && ! -L "$BASE/app/vless/menu.py" ]]; then
                exec 9>&-
                exec "$BASE/udr-vless" menu
            fi
            die "Настройки UDR-VLESS уже существуют. Для обновления используйте --update, для восстановления служб --restore. Настройка панели: udr-vless web LAN_IP --port PORT."
        fi ;;
esac
for cmd in curl openssl sha256sum tar ip iptables ip6tables iptables-restore ip6tables-restore sysctl systemctl install; do
    command -v "$cmd" >/dev/null || die "Нет $cmd."
done
/usr/bin/python3 -I -c 'import ssl, sys, zipfile; sys.exit(sys.version_info < (3,9))' || die "Нужен Python 3.9+."
[[ "${1:-}" == --rail-file ]] || check_space
TMP=$(mktemp -d "$BASE/.stage.XXXXXX")
if [[ -n "$INSTALL_PROXY" ]]; then echo "Загрузка через SOCKS5-прокси"; fi
KIT=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ ! -e "$KIT/SHA256SUMS" ]]; then
    fetch_kit
fi
verify_kit "$KIT"
if [[ "${1:-}" == --rail-file ]]; then
    /usr/bin/python3 -X utf8 -IB "$KIT/ctl.py" rail
    exit 0
fi
[[ ! -L "$BASE/nexus-module" ]] || die "Небезопасный каталог модуля Nexus."
install -d -m 700 "$BASE/nexus-module"
if [[ "${1:-}" != --update ]]; then
    /usr/bin/python3 -X utf8 -IB "$KIT/vless/boot.py" "$BASE" "$UNITS" vacant
    UDR_SETUP_PHASE=validate /usr/bin/python3 -X utf8 -IB "$KIT/ctl.py" setup --validate-only "$@"
fi
check_space
if [[ "${1:-}" == --update && ( -e "$BASE/xray-selected.json" || -L "$BASE/xray-selected.json" ) ]]; then
    /usr/bin/python3 -X utf8 -IB "$KIT/vless/core.py" "$BASE" "$TMP"
elif [[ "${1:-}" != --update && -f "$BASE/xray" && -z "${XRAY_ZIP:-}" ]] &&
        /usr/bin/python3 -X utf8 -IB "$KIT/vless/setup_install.py" "$BASE" reuse "$TMP"; then
    "$TMP/xray" version | grep '^Xray 26\.11\.9 ' || die "Не запускается Xray."
else
    get_core
fi
mkdir -p "$TMP/app/vless/static" "$TMP/app/systemd"
while read -r _ file; do
    install -m 600 "$KIT/$file" "$TMP/app/$file"
done < "$KIT/SHA256SUMS"
case "$(uname -m)" in
    aarch64|arm64) nexus="nexus-arm64" ;;
    x86_64|amd64) nexus="nexus-amd64" ;;
    *) die "Для Nexus нужна платформа ARM64 или x86-64." ;;
esac
if [[ -f "$TMP/app/vless/$nexus" ]]; then
    chmod 700 "$TMP/app/vless/$nexus"
    [[ $("$TMP/app/vless/$nexus" version) == udr-nexus/1 ]] || die "Не запускается клиент Nexus."
elif [[ "${1:-}" == --update ]]; then
    /usr/bin/python3 -IB - "$TMP/app" "$BASE" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0,sys.argv[1])
from vless import app_restore
app_restore.check_nexus(Path(sys.argv[2]))
PY
fi
worker="$TMP/app/vless/connect-${nexus#nexus-}"
chmod 700 "$worker"
[[ $("$worker" version) == udr-connect/1 ]] || die "Не запускается модуль подключений."
install -m 600 "$KIT/SHA256SUMS" "$TMP/app/SHA256SUMS"
install -m 700 "$KIT/install.sh" "$TMP/app/install.sh"
# Running via process substitution gives a non-seekable script FD, so the
# installed maintenance commands use a local wrapper, not the active FD.
cat > "$TMP/udr-vless" <<'CMD'
#!/bin/bash
set -eu
BASE=/data/udr-vless
if [[ $# == 0 && -t 0 && -t 1 ]]; then set -- menu; fi
if [[ "${1:-}" != "backup" && "${1:-}" != "xray" ]]; then cd "$BASE"; fi
case "${1:-}" in
    restore|uninstall|purge)
        action=$1
        shift
        exec bash ./app/install.sh "--$action" "$@" ;;
    *)
        # Prevent CLI mutations during an installer transaction. The
        # installer itself calls ctl.py directly while holding the lock.
        # Restore and Xray maintenance acquire their own installer lock.
        if [[ "${1:-} ${2:-}" != "backup restore" && "${1:-} ${2:-} ${3:-}" != "backup remote restore" && "${1:-}" != "xray" && "${1:-}" != "update" && "${1:-}" != "menu" && "${1:-} ${2:-}" != "drift repair" && "${1:-} ${2:-}" != "boot recover" ]]; then
            exec 8>"$BASE/install.lock"
            flock -sn 8 || { echo "UDR-VLESS installation/update is running." >&2; exit 1; }
        fi
        exec /usr/bin/python3 -X utf8 -IB "$BASE/app/ctl.py" "$@" ;;
esac
CMD
chmod 700 "$TMP/udr-vless"
if [[ "${1:-}" == --update ]]; then
    /usr/bin/python3 -X utf8 -IB "$TMP/app/vless/upgrade.py" "$BASE" "$TMP" "$UNITS"
    /usr/bin/python3 -X utf8 -IB "$BASE/app/vless/boot.py" "$BASE" "$UNITS" link
    exit 0
fi
/usr/bin/python3 -X utf8 -IB "$KIT/vless/setup_install.py" "$BASE" publish "$TMP"
/usr/bin/python3 -X utf8 -IB "$BASE/app/ctl.py" setup "$@"
expected_panel=none
if [[ -e "$BASE/web.json" ]]; then expected_panel=web; fi
for option in "$@"; do
    case "$option" in --web|--web=*) expected_panel=web ;; esac
done
if ! register_services; then
    /usr/bin/python3 -X utf8 -IB "$BASE/app/vless/setup_install.py" "$BASE" failed
    exit 1
fi
/usr/bin/python3 -X utf8 -IB "$BASE/app/vless/setup_install.py" "$BASE" finish "$expected_panel"
if ! command -v ssh >/dev/null; then echo 'Для автоматической установки на VPS нужен клиент OpenSSH. Ссылки vless:// можно вводить без него.'; fi
