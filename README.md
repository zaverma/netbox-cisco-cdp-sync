# NetBox CDP Sync

Утилита для автоматического создания кабелей в NetBox на основе CDP-соседей, найденных на сетевых устройствах через SNMPv3.

Скрипт опрашивает устройства из NetBox, читает CDP-таблицы, сопоставляет локальные и удалённые интерфейсы с объектами NetBox и создаёт кабели между свободными интерфейсами. Уже существующие кабели не изменяются и не удаляются.

## Возможности

- Получение списка устройств из NetBox API.
- Фильтрация устройств по роли и статусу.
- Опрос CDP через SNMPv3.
- Сопоставление интерфейсов с учётом популярных сокращений Cisco: `Gi`, `Te`, `Po`, `Hu`, `Twe` и других.
- Создание кабелей в NetBox только если оба интерфейса найдены и ещё не подключены.
- Режим `--dry-run` для проверки без изменений в NetBox.
- Однократный запуск или периодическая синхронизация по расписанию.
- Запуск локально или в Docker Compose.

## Требования

- NetBox с доступным API.
- API-токен NetBox с правами на чтение устройств/интерфейсов и создание кабелей.
- Устройства в NetBox должны иметь `primary_ip`.
- CDP должен быть включён на опрашиваемых устройствах.
- SNMPv3-доступ от хоста или контейнера до сетевых устройств.
- Python 3.12+ для локального запуска.

> Важно: CDP `Device ID` должен совпадать с именем устройства в NetBox. Сравнение выполняется без учёта регистра и завершающей точки.

## Быстрый старт через Docker Compose

1. Создайте `.env` из примера:

```bash
cp .env.example .env
```

2. Заполните `.env`:

```env
NETBOX_URL=https://netbox.example.com
NETBOX_TOKEN=put_your_netbox_token_here
NETBOX_VERIFY_SSL=true
NETBOX_TIMEOUT=30

SNMPV3_USERNAME=snmpuser
SNMPV3_SECURITY_LEVEL=authPriv
SNMPV3_AUTH_PROTOCOL=SHA
SNMPV3_AUTH_PASSWORD=change_me
SNMPV3_PRIV_PROTOCOL=AES128
SNMPV3_PRIV_PASSWORD=change_me

LOG_LEVEL=INFO
```

3. Настройте `config.yaml`.

4. Проверьте запуск без создания кабелей:

```bash
docker compose run --rm cdp-netbox-sync --config /app/config.yaml --dry-run
```

5. Запустите сервис:

```bash
docker compose up -d --build
```

Файл `docker-compose.yml` содержит пример `extra_hosts` и syslog-логирования. Перед использованием в другой среде проверьте эти параметры и замените их на свои.

## Локальный запуск

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

cp .env.example .env
set -a
source .env
set +a

python cdp_netbox_sync.py --config config.yaml --dry-run
```

Запуск с реальным созданием кабелей:

```bash
python cdp_netbox_sync.py --config config.yaml
```

## Конфигурация

Основные параметры находятся в `config.yaml`.

```yaml
schedule:
  interval_hours: 24

scan:
  device_roles:
    - switches
  max_concurrency: 10
  snmp_port: 161
  snmp_timeout: 3
  snmp_retries: 1
  device_statuses:
    - active

cable:
  status: connected
  label: auto-cdp
```

### `schedule`

- `interval_hours: 24` - выполнять полный цикл раз в 24 часа.
- `interval_hours: 0` - выполнить один цикл и завершиться.
- Если `schedule.interval_hours` пустой или отсутствует, скрипт тоже выполнит один цикл.

При периодическом запуске конфиг перечитывается перед каждым циклом.

### `scan`

- `device_roles` - список ролей устройств из NetBox. Можно указывать slug или точное имя роли.
- `device_statuses` - список статусов устройств из NetBox. Если список пустой, будут опрашиваться устройства с любым статусом.
- `max_concurrency` - сколько устройств опрашивать параллельно.
- `snmp_port` - UDP-порт SNMP.
- `snmp_timeout` - таймаут SNMP-запросов в секундах.
- `snmp_retries` - количество повторных попыток SNMP.

### `cable`

- `status` - статус создаваемого кабеля. Для актуальных версий NetBox обычно подходит `active`; значение `connected` также поддерживается и будет сопоставлено с доступным статусом NetBox, если API вернёт список вариантов.
- `label` - метка создаваемых кабелей.

## Переменные окружения

| Переменная | Обязательная | Значение по умолчанию | Описание |
| --- | --- | --- | --- |
| `NETBOX_URL` | да | - | URL NetBox без `/api` в конце. |
| `NETBOX_TOKEN` | да | - | API-токен NetBox. |
| `NETBOX_VERIFY_SSL` | нет | `true` | Проверять SSL-сертификат NetBox. |
| `NETBOX_TIMEOUT` | нет | `30` | Таймаут HTTP-запросов к NetBox. |
| `SNMPV3_USERNAME` | да | - | SNMPv3 username. |
| `SNMPV3_SECURITY_LEVEL` | нет | `authPriv` | `noAuthNoPriv`, `authNoPriv` или `authPriv`. |
| `SNMPV3_AUTH_PROTOCOL` | нет | `SHA` | `NONE`, `MD5`, `SHA` или `SHA1`. |
| `SNMPV3_AUTH_PASSWORD` | зависит от режима | - | Обязателен для `authNoPriv` и `authPriv`. |
| `SNMPV3_PRIV_PROTOCOL` | нет | `AES128` | `NONE`, `DES`, `3DES`, `AES`, `AES128`, `AES192` или `AES256`. |
| `SNMPV3_PRIV_PASSWORD` | зависит от режима | - | Обязателен для `authPriv`. |
| `LOG_LEVEL` | нет | `INFO` | Уровень логирования Python. |
| `CONFIG_FILE` | нет | `/app/config.yaml` | Путь к конфигу, если не передан `--config`. |

## Как работает синхронизация

1. Скрипт загружает все устройства из NetBox.
2. Выбирает устройства с ролями из `scan.device_roles` и статусами из `scan.device_statuses`.
3. Для каждого выбранного устройства берёт `primary_ip`.
4. Через SNMPv3 читает таблицы интерфейсов и CDP.
5. Находит локальный интерфейс в NetBox.
6. Находит соседнее устройство по CDP `Device ID`.
7. Находит удалённый интерфейс по CDP port ID.
8. Если оба интерфейса свободны, создаёт кабель с заданными `status` и `label`.

Скрипт пропускает связь, если:

- у устройства нет `primary_ip`;
- SNMP-опрос завершился ошибкой;
- локальный или удалённый интерфейс не найден в NetBox;
- соседнее устройство не найдено в NetBox;
- один из интерфейсов уже имеет кабель;
- такая пара интерфейсов уже была обработана в текущем цикле.

## CLI

```bash
python cdp_netbox_sync.py --config config.yaml
```

Параметры:

- `--config` - путь к YAML-конфигу.
- `--dry-run` - только вывести действия в лог, не создавать кабели.

## Проверка перед продакшеном

Перед первым реальным запуском рекомендуется:

1. Проверить, что устройства в NetBox имеют корректные `primary_ip`.
2. Убедиться, что роли и статусы в `config.yaml` выбирают только нужные устройства.
3. Запустить `--dry-run`.
4. Посмотреть счётчики в итоговой строке `Summary`.
5. После успешной проверки запустить без `--dry-run`.

## Безопасность

Не коммитьте `.env`: файл содержит токены и SNMP-пароли. В репозитории должен оставаться только `.env.example`.
