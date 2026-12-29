# Клиент Nexus для UDR-VLESS

Клиент реализует Nexus Protocol v1 на базе библиотек локального проекта NexusTunnel. Рабочий процесс в `cmd/udr-nexus` использует TLS 1.3, ALPN `h3`, аутентификацию токеном устройства и CONNECT-IP. Он привязывает UDP-сокет к заданному WAN. Адрес сервера передаёт контроллер после разрешения имени. Переключение между каналами и правилами UniFi остаётся в UDR-VLESS.

В комплекте есть готовые клиенты для Linux ARM64 и x86-64. Для пересборки нужны Go 1.27.5, Python 3.9+ и зависимости из `go.sum`. Команды запускаются в корне UDR-VLESS.

```bash
python3 tools/build_nexus.py --check
```

Для разработки пересоберите оба клиента и подготовьте временный стенд вне дерева проекта.

```bash
fixtures=$(mktemp -d)
python3 tools/build_nexus.py --fixtures "$fixtures"
bash tools/checksums.sh
python3 tools/sync_guide.py
bash install.sh --verify
```

Стенд запускается с правами root на отдельной тестовой машине Linux с TUN, IPv6, iproute2, iptables, OpenSSL, util-linux и Xray 26.11.9. Проверяйте архитектуру и путь к заранее проверенному Xray. Пример для x86-64 с Xray в `/opt/xray`.

```bash
export NEXUS_LAB="$fixtures/amd64/lab" XRAY_BIN=/opt/xray
for suite in "$fixtures"/amd64/*.test; do "$suite" -test.v || exit 1; done
unshare -nm bash -ec 'mount --make-rprivate /; mount -t sysfs sysfs /sys; python3 -IBu tests/nexus_netns.py'
```

Стенд использует только loopback в отдельном сетевом пространстве. Сертификаты и токен создаются на один запуск. Проверяются вход в панель, применение профиля, подлинность сервера и клиента, запрет перехода на TCP, передача данных, ограничение числа IP-потоков, отказ обоих каналов и восстановление. Сервер `cmd/udr-lab` и тестовые программы не входят в установленное приложение.
