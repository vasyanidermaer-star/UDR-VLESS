# UDR-VLESS для UniFi Dream Router и UDR7

UDR-VLESS направляет трафик выбранных устройств через Xray. Единственный клиентский VPN-транспорт — VLESS. Начните с одной ссылки `vless://` или [своего VPS](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/vps.md). Если добавите резервный VLESS, роутер переключится на него при отказе основного.

**[1.6.0-rc.91](https://github.com/vasyanidermaer-star/UDR-VLESS/tree/release-1.6.0-rc.91) · релиз-кандидат** · [Изменения](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/CHANGELOG.md) · [GitHub Actions](https://github.com/vasyanidermaer-star/UDR-VLESS/actions?query=branch%3Arelease-1.6.0-rc.91) · [ZIP](https://github.com/vasyanidermaer-star/UDR-VLESS/archive/refs/heads/release-1.6.0-rc.91.zip) · [TAR.GZ](https://github.com/vasyanidermaer-star/UDR-VLESS/archive/refs/heads/release-1.6.0-rc.91.tar.gz)

[Установка](#установка-с-веб-панелью) · [Обновление](#обновление-существующего-udr-vless) · [SSH и SOCKS5](#другие-способы-установки) · [Выбор выхода](#как-выбрать-выход) · [Проверка](#проверка-и-обслуживание)

Команды ниже устанавливают **1.6.0-rc.91**. Для стабильной версии **[1.5.3](https://github.com/vasyanidermaer-star/UDR-VLESS/tree/release-1.5.3)** из `main` используйте [отдельную инструкцию](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.5.3/README.md#установка-с-веб-панелью).

## Что можно настроить

- **До девяти профилей UniFi** с одним или несколькими каналами VLESS, до восьми на профиль. Для независимого резерва используйте разные серверы. Поддерживаются и [разные порты одного IPv4](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/channels.md#one-ip).
- **Смена основного и резервного на лету.** В **Обзоре** нажмите **Назначить основным** или **Назначить резервным**. Серверы сразу поменяются местами без перезапуска Xray. Для временного выбора нажмите **Активировать**. В профиле от трёх каналов можно [поменять два резерва](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/channels.md#hot-roles), оставив трафик на действующем сервере.
- **[Сравнение двух каналов](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/operations.md#translate-compare)** на одном IPv4 Google Переводчика. Вы увидите время до первого байта и получения HTML. Маршрут устройств останется прежним.
- **[Резервные копии с паролем](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/backup.md#manual-password)** вручную и по расписанию. Проверить поддержку на своей прошивке можно командой `udr-vless backup capabilities`.
- **[Восстановление после обновления UniFi](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/maintenance.md#boot-note)**. Заранее сохраните в панели памятку с командами SSH на случай потери системных служб.
- **[Резервный DoH](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/guide.md#dns-backoff)**. По желанию прокси может временно обращаться к нему первым при повторных тайм-аутах основного сервера.
- **[Подписки VLESS](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/channels.md#sub-compare)** с подбором по стране, проверкой HTTPS и заменой исчезнувших узлов по разрешению владельца.
- **Отдельный выход в интернет** для домена, страны, списка IP, удалённой сети Site-to-Site или одного VPN-клиента. Можно выбрать профиль с автоматическим переключением, роль, конкретный VLESS или прямой выход через WAN.

<details>
<summary>Показать смену ролей в разделе «Обзор»</summary>

![Кнопки выбора основного и резервного сервера для четырёх тестовых каналов](docs/hot-roles.png)

</details>

## Перед установкой

Для установки по SSH подключитесь к UDR как `root` из локальной сети. Понадобятся UniFi OS с systemd, ARM64, `/dev/net/tun`, Python 3.9+ и минимум 85 МиБ свободного места в `/data`. [Все требования и подготовка UniFi](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/guide.md#перед-установкой).

**Скопируйте нужный блок целиком.** Он сверит SHA-256 установщика перед запуском. Установщик сам скачает и проверит файлы UDR-VLESS. Если GitHub недоступен с роутера, используйте [локальный архив](#другие-способы-установки).

## Установка с веб-панелью

Для первой установки замените `192.168.10.1` на **LAN-адрес роутера**. Если порт `4443` занят, укажите другой свободный порт.

```bash
(
  set -e
  work=$(mktemp -d /tmp/udr-vless.XXXXXXXX)
  trap 'rm -f -- "$work/install.sh" && rmdir -- "$work"' EXIT
  cd "$work"
  curl -q -fsSL --proto '=https' --retry 3 --connect-timeout 12 -o install.sh \
    https://raw.githubusercontent.com/vasyanidermaer-star/UDR-VLESS/release-1.6.0-rc.91/install.sh
  echo 'a8174252b16065d4d7334e98f421db72c50299236438ff14b153080c28ad4cf9  install.sh' | sha256sum -c -
  bash install.sh --web 192.168.10.1 --port 4443
)
```

1. В мастере выберите отдельный **VPN Client** UniFi. Если такого профиля ещё нет, оставьте имя пустым и импортируйте созданный `/data/udr-vless/rail.conf` в **Settings → VPN → VPN Client → WireGuard**. WireGuard нужен UniFi для выбора таблицы маршрутизации. Интернет-трафик передаёт Xray через VLESS.
2. Создайте **Policy-Based Route** через этот профиль для одного тестового устройства с назначением **Any** и включённым **Kill Switch**. Для управления роутером используйте другое устройство. В мастере укажите имя профиля, например `wgclt2`, и задайте пароль администратора длиной от 12 символов.
3. Откройте `https://192.168.10.1:4443/` со своим адресом и портом. Сверьте отпечаток сертификата с выводом SSH. Войдите как `admin` с заданным паролем. Не открывайте порт панели в интернет.
4. В разделе **Туннели** вставьте ссылки `vless://` или настройте VPS. Для одного сервера отметьте **Один основной сервер без резерва**. Нажмите **Применить** и перейдите к [проверке](#проверка-и-обслуживание).

## Обновление существующего UDR-VLESS

Перед обновлением сохраните [резервную копию](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/backup.md). При перезапуске служб соединения могут ненадолго прерваться. Выберите **один** способ.

**В панели** откройте **Настройки → Обновление UDR-VLESS**, выберите **Включая релиз-кандидаты** (`candidate`), нажмите **Сверить версию** и **Проверить комплект**. Проверьте номер выпуска и [SHA-256 установщика](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/install.sh.sha256), затем подтвердите обновление.

**По SSH** можно обновиться до `1.6.0-rc.91`, в том числе с `1.5.3`. Флаг `--update` сохраняет настройки, ссылки VLESS, адрес панели и пароль администратора. Указывать `--web` или `--port` при обновлении не нужно.

```bash
(
  set -e
  work=$(mktemp -d /tmp/udr-vless.XXXXXXXX)
  trap 'rm -f -- "$work/install.sh" && rmdir -- "$work"' EXIT
  cd "$work"
  curl -q -fsSL --proto '=https' --retry 3 --connect-timeout 12 -o install.sh \
    https://raw.githubusercontent.com/vasyanidermaer-star/UDR-VLESS/release-1.6.0-rc.91/install.sh
  echo 'a8174252b16065d4d7334e98f421db72c50299236438ff14b153080c28ad4cf9  install.sh' | sha256sum -c -
  bash install.sh --update
)
```

Если после обновления UniFi OS исчезли обе службы, а каталог `/data/udr-vless` сохранился, выполните по SSH `/data/udr-vless/udr-vless boot recover`. Для запуска через `/data/on_boot.d` нужен работающий обработчик. Посмотрите [порядок восстановления служб](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/maintenance.md#сверка-и-восстановление). [Проверка версии и откат UDR-VLESS](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/updates.md#локальный-откат).

## Другие способы установки

<details>
<summary>По SSH без веб-панели</summary>

Мастер предложит указать ссылки или настроить VPS. Для одной ссылки без резерва замените строку `bash install.sh` на `bash install.sh --single`. Вводите ссылки в мастере, чтобы они не попали в историю команд.

```bash
(
  set -e
  work=$(mktemp -d /tmp/udr-vless.XXXXXXXX)
  trap 'rm -f -- "$work/install.sh" && rmdir -- "$work"' EXIT
  cd "$work"
  curl -q -fsSL --proto '=https' --retry 3 --connect-timeout 12 -o install.sh \
    https://raw.githubusercontent.com/vasyanidermaer-star/UDR-VLESS/release-1.6.0-rc.91/install.sh
  echo 'a8174252b16065d4d7334e98f421db72c50299236438ff14b153080c28ad4cf9  install.sh' | sha256sum -c -
  bash install.sh
)
```

</details>

<details>
<summary>Через SOCKS5</summary>

Замените адреса прокси и роутера на свои. Блок использует один прокси для загрузки установщика, комплекта и Xray. Для обновления замените строку запуска на `bash install.sh --update --proxy "$PROXY"`.

```bash
(
  set -e
  PROXY=socks5h://192.168.1.1:1078
  work=$(mktemp -d /tmp/udr-vless.XXXXXXXX)
  trap 'rm -f -- "$work/install.sh" && rmdir -- "$work"' EXIT
  cd "$work"
  curl -q -fsSL --proto '=https' --retry 3 --connect-timeout 12 --proxy "$PROXY" --noproxy '' -o install.sh \
    https://raw.githubusercontent.com/vasyanidermaer-star/UDR-VLESS/release-1.6.0-rc.91/install.sh
  echo 'a8174252b16065d4d7334e98f421db72c50299236438ff14b153080c28ad4cf9  install.sh' | sha256sum -c -
  bash install.sh --proxy "$PROXY" --web 192.168.10.1 --port 4443
)
```

</details>

<details>
<summary>Из локального архива или с предварительной проверкой</summary>

Скачайте на компьютер [TAR.GZ 1.6.0-rc.91](https://github.com/vasyanidermaer-star/UDR-VLESS/archive/refs/heads/release-1.6.0-rc.91.tar.gz). Скопируйте его на UDR как `/tmp/udr-vless.tar.gz`. Для установки без доступа к GitHub также скопируйте [Xray 26.11.9 для ARM64](https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm64-v8a.zip) в `/tmp/Xray-linux-arm64-v8a.zip`.

Распакуйте комплект и выполните проверку, подставив LAN-адрес UDR. `--dry-run` не запускает установку.

```bash
work=$(mktemp -d /tmp/udr-kit.XXXXXXXX) &&
tar -xzf /tmp/udr-vless.tar.gz --no-same-owner --strip-components=1 -C "$work" &&
cd "$work" &&
echo 'a8174252b16065d4d7334e98f421db72c50299236438ff14b153080c28ad4cf9  install.sh' | sha256sum -c - &&
bash install.sh --verify &&
bash install.sh --dry-run --web 192.168.10.1 --port 4443
```

После успешной проверки в том же каталоге выполните **одну** команду. Если роутер может скачать Xray, опустите `XRAY_ZIP=…`.

- Первая установка с панелью — `XRAY_ZIP=/tmp/Xray-linux-arm64-v8a.zip bash install.sh --web 192.168.10.1 --port 4443`.
- Обновление — `XRAY_ZIP=/tmp/Xray-linux-arm64-v8a.zip bash install.sh --update`.

В архиве есть автономное руководство `index.html`. Распакуйте архив на компьютере и откройте этот файл в браузере.

</details>

## Как выбрать выход

1. В разделе **Маршрутизация → Выход для доменов, стран, списков и VPN** отметьте домены, страны или списки IP. Для удалённой сети откройте **VPN · Site-to-Site → Выбрать выход для VPN**, укажите входящий туннель и отметьте подсети или введите IPv4-адрес клиента.
2. В поле **Выход** выберите нужный вариант. Нажмите **Назначить профиль**, **Назначить VLESS** или **Без профиля · WAN**.
3. Проверьте назначения и нажмите **Сохранить маршрутизацию**.

| Выбор | Как пойдёт трафик |
| --- | --- |
| Профиль с автовыбором | Через активный VLESS профиля с автоматическим переключением на резерв. |
| Основной или резервный по роли | Через сервер, который сейчас занимает выбранную роль. |
| Конкретный VLESS | Через закреплённый сервер даже после смены ролей. При его отказе трафик блокируется. |
| Без профиля · WAN | Напрямую через провайдера. |
| По общим правилам | Индивидуальное назначение снимается. |

Для [доменов](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/policy.md#exit-routing) нужен DNS роутера через VLESS или перехват DNS в UDR-VLESS. Для [Site-to-Site](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/policy.md#vpn-exits) удалённая сторона должна направить нужный интернет-трафик IPv4 на этот UDR. Маршруты между площадками сохраняются.

<details>
<summary>Показать выбор VLESS для двух удалённых подсетей</summary>

![Выбор входящего VPN, подсетей и конкретного сервера для выхода в интернет](docs/vpn-exits.png)

</details>

**Временно пустить весь трафик напрямую** можно в **Обзор → Весь трафик напрямую**. Подтвердите действие паролем администратора. В этом режиме для управляемых профилей отключаются VLESS, Kill Switch и защита DNS UDR-VLESS. Для возврата нажмите **Включить VPN**. [Подробнее о прямом режиме](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/operations.md#direct-wan).

## Проверка и обслуживание

Через 15 секунд после запуска проверьте версию, профили и доступность каналов.

```bash
udr-vless versions
udr-vless profiles status
udr-vless selftest --full --explain
udr-vless drift
```

При включённом DoH для роутера или DNS-прокси проверьте оба сервера через **DNS → Проверить DoH** или `udr-vless dns --test-doh`. Можно выбрать [профиль и канал](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/guide.md#dns-parallel) без переключения устройств. Для резерва первого дополнительного профиля выполните `udr-vless dns --test-doh --profile 1 --role backup`.

Сравните внешний IP на тестовом устройстве и на устройстве вне правила UniFi. Отдельно проверьте DNS и IPv6. Для интерактивного управления по SSH выполните `udr-vless dashboard`.

Сравнить два сервера можно в разделе **Инструменты → Google Переводчик · сравнить каналы** или по SSH командой `udr-vless translate main --compare backup`. UDR выполнит четыре пары загрузок HTML через выбранные VLESS на одном адресе Google. Порядок каналов и маршрут устройств сохранятся.

Если сайты открываются медленно, [сравните прямой путь и SOCKS5 в Chrome](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/guide.md#если-сайт-быстрее-через-socks5) с компьютера, включённого в нужное правило UniFi.

## Руководства

[Автономное руководство](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/index.html) открывается в браузере с диска. В одном файле собраны инструкция, снимки панели и поиск по командам и настройкам. Для загрузки обновлений и открытия внешних ссылок понадобится сеть.

| Задача | Где искать |
|---|---|
| Установка, PBR, DNS, [проверка DoH](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/guide.md#dns-parallel), GeoIP, MTU и скорость | [Настройка UDR](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/guide.md) |
| Один сервер, резервы, [сравнение узлов подписки](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/channels.md#sub-compare), приоритеты | [Каналы VLESS](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/channels.md) |
| Свой сервер, аудит, защита SSH, замена ключей и обновление | [Управление VPS](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/vps.md) |
| IPv6, аварийный WAN, правила для трафика UDR | [Политики маршрутизации](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/policy.md) |
| Входящие соединения, порты и ограничение доступа | [Безопасность WAN](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/SECURITY.md) |
| Панель, права, TOTP, журналы, тесты сети, учёт по MAC | [Диагностика и доступ](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/operations.md) |
| Экспорт, расписание, проверка и восстановление | [Резервные копии](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/backup.md) |
| REST, Prometheus, MQTT и Home Assistant | [Интеграции](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/metrics.md) |
| Telegram, ntfy, вебхуки и отчёты | [Уведомления](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/notifications.md) |
| Проверка, обновление и откат | [UDR-VLESS](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/updates.md) · [Xray](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/xray.md) |
| Мастер, восстановление после прошивки, удаление | [Обслуживание](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/maintenance.md) |
| Сравнение с UDR-Amnezia 1.16.1 | [Результат по этапам](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/PARITY_PROGRESS.md) · [Исходный аудит](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/PARITY_AUDIT.md) · [HTTP, настройки и CLI в rc.72](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/PARITY_MAP.md) |

## Что проверено

В предыдущих версиях на UDR7 с UniFi OS 6.1.7 проверены два профиля PBR с основным и резервным Xray, обновление с сохранением настроек, веб-панель, аудит правил, UDP DNS, HTTPS и загрузка Google Переводчика. Тесты отказов, смены ролей и восстановления выполняются в изолированных сетях. [Матрица возможностей](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/UPSTREAM_PARITY.md) содержит [ссылки на тесты](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/UPSTREAM_PARITY.md#как-проверяется-паритет) и условия проверки внешних подключений владельца.

## Происхождение

UDR-VLESS — самостоятельный форк [UDR-Amnezia](https://github.com/stebasha/UDR-Amnezia) с [историей исходного проекта](https://github.com/stebasha/UDR-Amnezia/commit/df194559db2be103a5d3a8519e31730e7d45d9f3). [Сравнение возможностей](https://github.com/vasyanidermaer-star/UDR-VLESS/blob/release-1.6.0-rc.91/docs/PARITY_PROGRESS.md).
