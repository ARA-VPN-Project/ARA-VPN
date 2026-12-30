# Сводка с Exit · Exit service report

## Русский

Когда сайты перестают открываться, полезно знать, перезапускалась ли служба на выходном узле. Команда `ara report send` один раз проверяет выбранную службу systemd и отправляет на панель шесть показателей. Чтобы получать сводки регулярно, настройте таймер на нужных узлах. По умолчанию отправка выключена.

| Поле | Значение |
|---|---|
| `node` | Заданный короткий ID узла |
| `at` | Время выборки UTC |
| `state` | active, activating, inactive, failed или unknown |
| `errors`, `warnings` | Число записей журнала с приоритетами 0–3 и 4 за последние 30 секунд |
| `restarts` | Текущий накопительный счётчик systemd NRestarts |

Значения ограничены миллионом. В журналах учитывается поле PRIORITY. Имена клиентов, содержимое сообщений, адреса и ключи в отчёт не включаются. Интервалы скользящие. Пропущенные интервалы не воспроизводятся, соседние выборки могут частично пересекаться. Отсутствие событий не подтверждает доступность VPN.

### Подготовка

Укажите в окружении службы управления `ARA_EXIT_REPORT_KEYS` с абсолютным путём к закрытому файлу JSON. Ключи объекта — идентификаторы узлов, значения — отдельные для каждого узла криптографически случайные 32 байта в виде 64 строчных шестнадцатеричных цифр. Используйте защищённую доставку секретов и права `0600`. Не используйте токен администратора. Без карты токенов API приёма отключён. Соединение с `ara-control` должно быть защищено TLS до самой службы. Публичный доступ к панели для этого не нужен.

На Exit создайте файл `/etc/ara-report/report.json` с правами `0600` у отдельного пользователя `ara-report`. Подставьте имя реально установленной службы и origin управления. Вставьте секрет в файл через менеджер секретов, не через аргументы командной строки. В примере оставлено пустое поле, которое программа отклонит до настройки.

```json
{
  "node": "exit-one",
  "unit": "ara-exit.service",
  "control_url": "https://control.example",
  "token": ""
}
```

Синхронизируйте часы, проверьте наличие `/usr/bin/systemctl`, `/usr/bin/journalctl` и возможность чтения системного журнала. Проверьте локальный результат от имени пользователя службы до сетевой отправки.

```sh
ara report send --dry-run --config /etc/ara-report/report.json --json
```

Для пробной отправки уберите `--dry-run`. При ответе HTTP 202 программа вернёт `sent=true`. На стороне управления для проверки событий доступна команда `ara node-events --node exit-one --source report --json`. Панель отклоняет повторные метки времени, отчёты старше 90 секунд и время более чем на 15 секунд в будущем.

### Таймер systemd · systemd timer

Пример `/etc/systemd/system/ara-report.service`. Сверьте путь через `command -v ara`. Группа `systemd-journal` даёт процессу возможность читать системный журнал. Назначайте её только изолированной службе, если она нужна для чтения.

```ini
[Unit]
Description=Send service counters to control
After=network-online.target

[Service]
Type=oneshot
User=ara-report
Group=ara-report
SupplementaryGroups=systemd-journal
ExecStart=/usr/bin/ara report send --config /etc/ara-report/report.json --json
TimeoutStartSec=20s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
CapabilityBoundingSet=
UMask=0077
```

Пример `/etc/systemd/system/ara-report.timer`.

```ini
[Unit]
Description=Report service counters every 30 seconds

[Timer]
OnActiveSec=30s
OnUnitActiveSec=30s
AccuracySec=1s
Unit=ara-report.service

[Install]
WantedBy=timers.target
```

```sh
systemctl daemon-reload
systemctl enable --now ara-report.timer
systemctl status ara-report.timer
```

Для отключения остановите таймер командой `systemctl disable --now ara-report.timer` и отзовите токен узла на стороне управления.

## English

Reporting is opt-in. The command reads ActiveState and NRestarts for one service, then requests only journal priorities for the last 30 seconds. It posts the configured node ID, UTC timestamp, allowlisted state, error and warning counts, and cumulative NRestarts. Counts are capped at one million. The 30-second windows can overlap or have gaps. These counters do not establish end-to-end VPN health.

Configure `ARA_EXIT_REPORT_KEYS` on control with the absolute path to a private 0600 JSON map from node IDs to unique 32-byte cryptographically random tokens encoded as 64 lowercase hex characters. Use a separate reporting credential per node. The endpoint requires TLS at the control process. Neither cleartext HTTP nor redirects are allowed. The client sends a single POST to `/api/v1/node-report`.

Create a dedicated unprivileged reporter user and owner-only mode-0600 configuration using the example above. Supply the actual unit, HTTPS origin and token through a secure file. The empty example token cannot authenticate. Check clock synchronization and local journal access. The systemd-journal group allows broad journal reads and should be scoped to the isolated service. Run the dry run first, then omit `--dry-run` for one delivery. HTTP 202 means accepted. Fresh samples must advance the timestamp and fall within 90 seconds behind or 15 seconds ahead of control time.

Use the example units only where regular reporting is desired. For rollback, disable and stop `ara-report.timer` and revoke the node token in control.
