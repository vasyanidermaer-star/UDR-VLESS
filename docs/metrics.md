# Мониторинг UDR-VLESS

Локальный экспорт по SSH доступен сразу. Сетевой экспорт использует HTTPS-порт панели UDR-VLESS и включается командой `udr-vless metrics-token` от root. Сохраните выданный токен в секретах клиента. Повторный запуск заменяет токен, а `udr-vless metrics-token --revoke` закрывает сетевой доступ к метрикам. Роутер хранит хэш токена. По токену доступны только GET `/metrics` и GET `/api/metrics`.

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
      - targets: ["192.168.84.1:8443"]
```

`udr_vless_profile_ready` показывает, получен ли свежий снимок для текущих настроек. `udr_vless_channel_up` отражает результат последней пробы, а `udr_vless_channel_active` указывает выбранный канал. Счётчики байтов начинаются заново при создании туннеля. Для графиков скорости используйте `rate()` на счётчиках или показатели `udr_vless_channel_receive_bits_per_second` и `udr_vless_channel_transmit_bits_per_second`.

## Home Assistant

В `secrets.yaml` заведите запись `udr_vless_authorization: "Bearer ВАШ_ТОКЕН"`. В `configuration.yaml` добавьте REST-датчики. Дополнительные профили доступны в `value_json.profiles['1']` и далее по их ID.

```yaml
rest:
  - resource: https://192.168.84.1:8443/api/metrics
    scan_interval: 15
    headers:
      Authorization: !secret udr_vless_authorization
    sensor:
      - name: UDR VLESS active channel
        unique_id: udr_vless_primary_active
        value_template: "{{ value_json.profiles.primary.active or 'unavailable' }}"
    binary_sensor:
      - name: UDR VLESS primary main reachable
        unique_id: udr_vless_primary_main_reachable
        device_class: connectivity
        value_template: "{{ value_json.profiles.primary.channels.main.up }}"
```

[Настройки REST в Home Assistant](https://www.home-assistant.io/integrations/rest/) · [Настройки опроса в Prometheus](https://prometheus.io/docs/prometheus/latest/configuration/configuration/).
