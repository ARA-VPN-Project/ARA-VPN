# Журнал выходов на главном сервере

Если связь прервалась и успела восстановиться, откройте журнал выходов. В нём видно, когда перестал отвечать основной канал, какой протокол подхватил трафик и когда связь вернулась.

В окружении `ara-control` задайте `ARA_MONITOR_EDGE_STATUS`. Укажите путь к доверенному локальному файлу состояния Edge. Панель читает его каждые пять секунд. Задержка относится к контрольному запросу через выход. Если данные перестали поступать, в журнале появится отметка об устаревшем замере.

Для отдельных сводок с зарубежных узлов включите HTTPS непосредственно на Control. В `ARA_EXIT_REPORT_KEYS` задайте абсолютный путь к обычному файлу JSON с правами `0600`, доступному только службе панели. Файл содержит объект, в котором каждому ID выхода соответствует свой случайный ключ из 32 байт в виде 64 строчных шестнадцатеричных цифр. Используйте отдельные ключи, не совпадающие с административным. Передайте каждому узлу только его ключ через защищённый канал. При замене обновите файл атомарно. Удаление записи прекращает приём новых отчётов этого узла. При отсутствии переменной приём отключён.

На выходе настройте `ara report send --config FILE` для службы транспорта и запускайте каждые 30 секунд. Панель принимает состояние службы и счётчики. Тексты ошибок, адреса посещённых сайтов, пароли и содержимое запросов в журнал не передаются. Статус службы и доступность выхода со стороны Edge проверяются независимо. После 90 секунд без отчётов статус последнего источника устаревает.

Файл `node-events.json` в каталоге состояния панели хранит 512 последних событий и последние показания. Права `0600`. Для смены ключей перезапуск не нужен. При отключении удалённой отчётности остановите таймер отправителя и уберите разрешение для соответствующего узла.

## API and operations

Control polls the trusted local Edge status every five seconds when `ARA_MONITOR_EDGE_STATUS` is configured. It records foreign exit and adapter transitions, failover, recovery and stale observations. Reports from an optional remote sender describe the service independently of the Edge canary.

- Authenticated `GET /api/v1/node-events` returns `events` newest first, `reports` keyed by node, and `capacity`. Events have `at`, `node`, `source`, `event` and `state` with optional `profile`, `probe_ms` and `count`. The private control state file is atomically replaced and capped at 512 events.
- `POST /api/v1/node-report` requires TLS on Control itself and a node-specific Bearer token. Set `ARA_EXIT_REPORT_KEYS` to an absolute path to a private 0600 JSON file mapping up to 256 node IDs to unique 64-character lowercase hex tokens from a secure random generator. Keep it separate from admin credentials. Remove an entry to revoke it. The file is reread per submission.
- Send one JSON object every 30 seconds. Required fields are `node` matching `^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`, `at` in RFC3339, `state` from `active|failed|inactive|activating|unknown` and integer `errors`, `warnings`, `restarts` between 0 and 1,000,000. Error and warning counts cover the sample period. Restarts are cumulative systemd counts. Control records deltas after the initial baseline.
- Control rejects unknown fields, duplicates, payloads over 1024 bytes, timestamps over 90 seconds old or 15 seconds ahead, repeated timestamps and intervals under 10 seconds per node. A global ceiling allows 64 attempts per second. Successful reports return HTTP 202. Stale reports are marked after 90 seconds. Avoid logging authorization headers.

```sh
go test ./cmd/ara-control -run '^TestNode(Event|Report)' -count=1
```
