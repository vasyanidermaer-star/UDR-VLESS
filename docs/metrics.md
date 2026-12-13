# Мониторинг UDR-VLESS

Локальный экспорт по SSH доступен сразу. Сетевой экспорт использует HTTPS-порт панели UDR-VLESS и включается командой `udr-vless metrics-token` от root. Сохраните выданный токен в секретах клиента. Повторный запуск заменяет токен, а `udr-vless metrics-token --revoke` отзывает этот токен. Именованные токены API управляются отдельно. Роутер хранит хэш токена. По токену доступны только GET `/metrics` и GET `/api/metrics`.

Скопируйте сертификат панели `/data/udr-vless/web.crt` на клиент по доверенному каналу. IP и порт в примерах замените на адрес своей панели. В Prometheus сертификат указывается в `ca_file`. В Home Assistant добавьте сертификат панели в хранилище доверенных сертификатов той среды, где работает Home Assistant Core.

## Prometheus

Добавьте задание в `scrape_configs`. Файл `/etc/prometheus/udr-vless.token` должен содержать только токен и быть доступен пользователю Prometheus.

```yaml
scrape_configs:
  - job_name: udr-vless
    scheme: https
    metrics_path: /metrics
    scrape_interval: 15s
    authorization:
      credentials_file: /etc/prometheus/udr-vless.token
    tls_config:
      ca_file: /etc/prometheus/udr-vless.crt
    static_configs:
      - targets: ["192.168.10.1:4443"]
```

`udr_vless_profile_ready` показывает, получен ли свежий снимок для текущих настроек. `udr_vless_channel_up` отражает результат последней пробы, а `udr_vless_channel_active` указывает выбранный канал. `udr_vless_channel_probe_failure_streak` содержит число неудачных проб подряд. В JSON ему соответствует `probe_failure_streak` внутри канала. Счётчики байтов начинаются заново при создании туннеля. Для графиков скорости используйте `rate()` на счётчиках или показатели `udr_vless_channel_receive_bits_per_second` и `udr_vless_channel_transmit_bits_per_second`.

### Состояние системы и Kill Switch

В `/api/v1/status` и `/api/metrics` поле `profiles.primary.kill_switch` относится к основному профилю. Для других профилей после `profiles` укажите номер. В Prometheus используйте `udr_vless_kill_switch{profile="primary"}`.

- `true` или 1 означает, что служба подтвердила блокирующий маршрут IPv4, ожидаемые маршруты по умолчанию и оба блока правил FORWARD для метки профиля, включая порядок и действие правил. Защита может работать и при отказе всех каналов.
- `false` или 0 означает обнаруженное расхождение или активный аварийный WAN. Сверьте `emergency_wan` и запустите `udr-vless selftest --explain`.
- `null` означает отсутствие подтверждения. Например, профиль выключен, проверка недоступна, настройки изменились или снимок старше 25 секунд. Строка этого профиля в Prometheus пропускается. Для оповещений контролируйте также `udr_vless_profile_ready` и отсутствие метрики.

В `health.status` доступны `ok`, `warning`, `critical` и `unknown`. Критическим считается отсутствие активного канала при свежем снимке, аварийный выход или обнаруженный сбой защиты. В `health.issues` суммируются замечания отчёта UDR, недоступные каналы и сбои защиты. Если нет активного маршрута при доступных каналах, добавляется одно замечание. Сводка роутера обновляется раз в минуту и действительна до 150 секунд. Проверки служб, часов и ошибок ядра выполняются каждые 15 минут.

Если `health.complete` ложно, известные замечания всё равно показываются. При нехватке данных и отсутствии выявленных проблем выводится `unknown`, число замечаний и `health.healthy` равны `null`. В Prometheus этим полям соответствуют `udr_vless_issues` и `udr_vless_healthy`. При неустановленном результате численная метрика пропускается.

## Home Assistant

В `secrets.yaml` заведите запись `udr_vless_authorization: "Bearer ВАШ_ТОКЕН"`. В `configuration.yaml` добавьте REST-датчики. Дополнительные профили доступны в `value_json.profiles['1']` и далее по их ID.

```yaml
rest:
  - resource: https://192.168.10.1:4443/api/metrics
    scan_interval: 15
    headers:
      Authorization: !secret udr_vless_authorization
    sensor:
      - name: UDR VLESS active channel
        unique_id: udr_vless_primary_active
        value_template: "{{ value_json.profiles.primary.active or 'unavailable' }}"
      - name: UDR VLESS health
        unique_id: udr_vless_health
        value_template: "{{ value_json.health.status }}"
      - name: UDR VLESS issues
        unique_id: udr_vless_issues
        value_template: "{{ value_json.health.issues }}"
        availability: "{{ value_json.health.issues is not none }}"
    binary_sensor:
      - name: UDR VLESS primary Kill Switch
        unique_id: udr_vless_primary_kill_switch
        value_template: "{{ value_json.profiles.primary.kill_switch }}"
        availability: "{{ value_json.profiles.primary.kill_switch is not none }}"
      - name: UDR VLESS primary main reachable
        unique_id: udr_vless_primary_main_reachable
        device_class: connectivity
        value_template: "{{ value_json.profiles.primary.channels.main.up }}"
```

## Именованные токены REST

Токены выдаются в разделе доступа панели или по SSH. Сохраните секрет сразу после выпуска. Для каждого клиента задайте самостоятельный токен. Чтобы сменить его без перерыва, выпустите новый под другим именем, обновите клиент и отзовите прежний. На UDR хранится только SHA-256 секрета. Восстановление переносимой копии сохраняет действующий список токенов этого роутера.

```sh
udr-vless tokens issue monitoring --scope read --days 90
udr-vless tokens issue automation --scope control --days 30
udr-vless tokens list
udr-vless tokens revoke automation
```

Используйте HTTPS панели с проверкой сертификата. Сохраните строку `Authorization: Bearer ВАШ_ТОКЕН` в отдельном файле `$HOME/.udr-header` с правами `0600`. Не используйте cookie панели. В примерах адрес, порт, имя интерфейса и путь к сертификату замените своими. Имена интерфейсов берите из текущего `/api/v1/status`.

| Путь | Права | Результат |
|---|---|---|
| GET `/metrics`, GET `/api/metrics` | read, control, metrics-token | Prometheus и JSON |
| GET `/api/v1/status` | read, control | Показатели, привязки и временный приоритет |
| GET `/api/v1/report/1`, `/api/v1/report/7`, `/api/v1/report/30` | read, control | Сводка за 1, 7 или 30 календарных дней по UTC |
| GET `/api/v1/channels/history` | read, control | 24 часовых интервала, статистика HTTPS, доступность и трафик TUN по профилям и каналам |
| GET `/api/v1/events` | read, control | До ста последних событий без ссылок |
| POST `/api/v1/priority` | control | Выбор `main` или `backup` на 60–3600 с, отмена через `auto` с нулевым сроком |
| POST `/api/v1/restart` | control | Запрос перезапуска `main` или `backup`, максимум раз в минуту на профиль |

```sh
base=https://192.168.10.1:4443
curl --cacert web.crt -H "@$HOME/.udr-header" "$base/api/v1/status"
curl --cacert web.crt -H "@$HOME/.udr-header" "$base/api/v1/channels/history"
curl --cacert web.crt -H "@$HOME/.udr-header" -H 'Content-Type: application/json' \
  -d '{"id":"1","rail":"wgclt2","role":"backup","seconds":300}' "$base/api/v1/priority"
curl --cacert web.crt -H "@$HOME/.udr-header" -H 'Content-Type: application/json' \
  -d '{"id":"primary","rail":"wgclt1","role":"backup"}' "$base/api/v1/restart"
```

HTTP 202 означает, что запрос принят. Дождитесь очередной пробы и сверьте журнал и состояние. При изменении привязки, устаревших проверках или недоступности второго канала контроллер откажет в перезапуске.

## Home Assistant через MQTT

Включите [интеграцию MQTT с обнаружением устройств](https://www.home-assistant.io/integrations/mqtt/#mqtt-discovery). Выберите уникальное имя устройства из 3–23 строчных латинских букв и цифр, начиная с буквы. Задайте IPv4 брокера и его DNS-имя для TLS. Для частного сертификата можно указать проверенный по независимому каналу отпечаток SHA-256 конечного сертификата в `--fingerprint`. При закреплении отпечатка он заменяет системную проверку цепочки. После замены такого сертификата обновите отпечаток.

```sh
udr-vless mqtt set 192.168.10.5 --node udrhome --hostname mqtt.example.org --username udr
udr-vless mqtt status
udr-vless mqtt off
```

Пароль вводится скрыто. На UDR он нужен для подключения и хранится в `mqtt.json` с правами `0600`. Переносимый архив не меняет эту настройку. Для анонимной телеметрии в доверенной LAN допустим `--plain` на порту 1883. В этом режиме команды и пароли запрещены. По умолчанию используется TLS на порту 8883.

- Брокер должен допускать публикацию устройства в `homeassistant/device/udrhome/config` и `udrvless/udrhome/{availability,state,result}`. Телеметрия обновляется примерно раз в 15 секунд. Датчики показывают общую оценку, число замечаний, Kill Switch для каждого включённого профиля, выбранный канал, доступность, время проверки HTTPS, долю ошибок, приём, передачу, загрузку, память и температуру.
- Для управления повторите настройку с `--control`. Выдайте роутеру только чтение `udrvless/udrhome/cmd/#`. Право записи в этот раздел оставьте доверенному контроллеру. Используйте отдельную учётную запись с паролем и TLS. Выбор канала действует пять минут. Команды публикуются без сохранения на брокере. Повторно доставленные при подписке сохранённые команды игнорируются.
- Только SSH допускает дополнительный параметр `--allow-reboot` с отдельным подтверждением. Он разрешает перезагрузку всего роутера. Кнопка в Home Assistant изначально выключена. Перезагрузка недоступна первые десять минут после старта. Сохранение формы MQTT в веб-панели снимает это разрешение.
- Для темы обнаружения разрешите сохранение сообщения на брокере и QoS 1. UDR ожидает подтверждение PUBACK. Телеметрия и команды используют QoS 0. Команды, полученные во время изменения списка компонентов, пропускаются. После изменения проверьте состояние в Home Assistant и повторите команду при необходимости.
- После изменения каналов и прав UDR сначала [снимает старые компоненты](https://www.home-assistant.io/integrations/mqtt/#mqtt-discovery), затем заменяет сохранённое описание актуальным. В `mqtt-components.json` хранятся хэш адреса, порта и ID устройства, идентификаторы компонентов и их типы. Пароли, ссылки и адреса серверов VLESS в этот файл не попадают. Список обновляется при изменении состава. При потере подтверждения удаление повторяется после восстановления связи.
- При отключении из работающей службы с доступным брокером удаляется публикация discovery. Если брокер недоступен, очистите сохранённую запись старого устройства на брокере отдельно.

[Настройки REST в Home Assistant](https://www.home-assistant.io/integrations/rest/) · [Настройки опроса в Prometheus](https://prometheus.io/docs/prometheus/latest/configuration/configuration/).
