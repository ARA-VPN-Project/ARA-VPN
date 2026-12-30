# Транспорт между узлами / Node transport

> Если перестали отвечать сразу все протоколы, понадобятся [аварийные пути между узлами](EMERGENCY_PATHS.md). В ARA VPN 0.1.7 их можно подготовить вместе с основной связью. Адрес выхода и порядок протоколов сохранятся.

## Как выбрать резерв

С телефона можно подключаться по VLESS, а между серверами использовать Hysteria2. Если UDP на этом участке работает нестабильно, попробуйте добавить TCP-канал к тому же выходу. Профиль на телефоне останется прежним.

| Порядок в примере | Канал | Что проверить |
|---|---|---|
| 1 | Hysteria2 по UDP | Стабильность загрузки и отдачи в часы пик |
| 2 | Trojan по TCP | Открываются ли сайты при недоступном UDP |
| 3 | AnyTLS по TCP | Дают ли повторные замеры преимущество перед вторым каналом |

Начните с двух соединений, одного по UDP и одного по TCP. Три разных названия в списке ещё не означают, что соединения откажут по отдельности. Если два профиля используют TCP, оба могут пострадать при проблеме с TCP. Если все они ведут на один VPS, ни один из них не переживёт остановку этого VPS.

1. В «Сети» создайте профили для одного выхода и добавьте их к связи с входным узлом. Включите автоматический выбор и проверьте порядок.
2. Передайте одинаковый объём данных в обе стороны несколько раз. Записывайте долю завершённых передач, задержку под нагрузкой и скорость. Устойчивый канал лучше поставить первым, даже если его пиковая скорость ниже.
3. На отдельном стенде отключите основной канал. Создайте новое подключение. Проверьте активный транспорт в панели и IP выхода на устройстве. Повторите со вторым каналом и верните исходные настройки.
4. Отдельно решите, что делать при отказе всего выхода. Если трафик должен оставаться в одной стране, запретите переход на неподходящий маршрут. Для доступности при полной потере сервера потребуется второй независимый выход.

Существующие соединения могут оборваться. Переключение выбирает путь для новых соединений. Список разрешённых клиенту протоколов при этом остаётся в настройках его подписки.


## Русский

Профиль связи задаёт канал от входной ноды Edge до выхода Exit. Клиентский вход, права подписки и лимиты остаются отдельными настройками. Панель и CLI сохраняют выбор в базе. Для каждого нового транспорта нужно один раз развернуть пару конфигураций sing-box. После этого Edge переключается между подготовленными адаптерами одного выхода без перезапуска.

| Протокол | Сеть | Защита и вариант |
|---|---|---|
| VLESS | TCP | TLS на обычном TCP, WebSocket или gRPC |
| VLESS | TCP | REALITY, опционально с Vision |
| Trojan | TCP | TLS на обычном TCP, WebSocket или gRPC |
| AnyTLS | TCP | TLS на обычном TCP |
| Hysteria2 | UDP | Встроенная поддержка TLS |

Откройте **Сеть → Транспорты между узлами → Добавить**. Сначала выберите выходной узел. Следом выберите протокол и один из показанных способов передачи. Для TLS укажите имя в сертификате выхода. Для другого канала сохраните отдельный профиль. Затем в настройках связи выберите основной и резервные каналы одного выхода. Панель выделяет недоступные варианты. Добавить их в действующую связь можно после установки на обоих узлах.

**Сайт для REALITY.** По умолчанию используется ваш TLS-сервис на IP выхода. Укажите его имя и отдельный TCP-порт, например 443. Для Google, Microsoft или Apple панель подставляет имя и порт 443. Кнопка **Выбрать случайно** выбирает один сайт до сохранения. Адрес выхода сохраняется. Проверяйте доступность выбранного сайта с выходного узла, поскольку от него зависит установление соединения. Для возврата подготовьте профиль со своим TLS-сервисом и проверьте его на обоих узлах.

В консоли пример для автоматического выбора сайта выглядит так.

```sh
ara node transport add-profile --node exit-a --protocol vless --security reality --reality-site random --generate-secret --json
```

Сохранённый профиль содержит конкретный сайт. В API передавайте `reality_site` вместе с соответствующими полями `server_name` и `reality_handshake_port`. Сайт не выбирается заново при подключениях или перезапуске.

**Проверка портов.** Адаптер слушает на входном узле, серверный порт относится к выходному узлу. Для проверки важны адрес и протокол на каждом из узлов. Один и тот же номер на разных серверах допустим. Перед установкой проверьте, что порт на самом выходе свободен. Панель видит сохранённые назначения, но чужая программа может занять удалённый порт до запуска.

По умолчанию панель создаёт новый UUID или пароль на сервере. В «Дополнительно» можно ввести существующий секрет, указать путь WebSocket, имя сервиса gRPC или файл собственного CA. Путь WebSocket по умолчанию `/ara`. Имя gRPC по умолчанию `ara.Transit`. Поля пути и сервиса ограничены 128 символами. Для WebSocket используется ALPN `http/1.1`, для gRPC — `h2`.

### Подготовка без изменения действующей связи

1. Сохраните резервную копию БД SQLite средствами SQLite, существующие конфигурации адаптеров и привязку связи. Храните резервные копии как секреты.
2. Создайте профиль. Пример для отдельного тестового выхода с параметрами-заглушками приведён ниже. Вместо `--generate-secret` можно использовать `--password-stdin` или `--password-file`.
3. Подготовьте оба файла в новом закрытом каталоге через `render --profile-id`. Существующая привязка останется прежней. Для TLS укажите пути к сертификату и ключу на Exit. Для REALITY эти аргументы нужно опустить. Параметр `--out` обязателен. Команда с `--json` возвращает пути файлов. Каждому файлу назначаются права 0600.
4. На изолированном стенде проверьте оба файла через `sing-box check -c`. Запустите сначала выход, затем адаптер. Проверьте приём TCP и UDP, выбранный IP, лимиты, отказ и доступность управления. Для переключения в согласованное окно сохраните новый профиль связи в панели или через `ara link set-profile` и разверните проверенные файлы на соответствующих узлах. Сначала сохраните прежние порты доступными для возврата.
5. Если проверка не прошла, верните предыдущие файлы на обоих концах и прежнюю привязку по её ID. Для ранее неуправляемой TCP-связи используйте `--legacy` с сохранённой статической конфигурацией. Для старых одиночных профилей сохраняется проверка совпадения сети TCP или UDP. В списке транспортов одной связи можно сочетать обе сети.

```sh
ara node transport add-profile --node exit-a --protocol vless --security tls \
  --stream ws --ws-path /ara --server-name exit.example --generate-secret --json

ara node transport render --link "$LINK_ID" --profile-id "$PROFILE_ID" \
  --endpoint 192.0.2.10:30443 --socks-port 31172 \
  --server-cert /etc/ara/tls/cert.pem --server-key /etc/ara/tls/key.pem \
  --out "$STAGING_DIR" --json
```

Варианты для создания профиля через CLI и API приведены в общей таблице ниже. Секреты передаются в защищённый общий слой, который проверяет хеш плана перед записью. В план и ответы API не попадает приватный ключ X25519. Он хранится отдельно от метаданных профиля в таблице секретов и записывается только в файл выхода. Открытый ключ и short ID входят в параметры подключения. Для REALITY создайте профиль в панели или через CLI. Декларативная топология поддерживает TLS, включая WebSocket и gRPC.

Старая база получает три пустых поля без изменения профилей. Для баз 0.1.2 расширение ограничения протоколов требуется только при первом создании профиля AnyTLS. Эта операция выполняется в транзакции с проверкой переноса строк и внешних ключей. При нестандартной схеме миграция может быть отклонена. Перед возвратом к старой версии ARA верните совместимые профили и конфигурации. Предыдущая версия не понимает новые варианты.

### Только IPv6 между Edge и Exit

Параметр `--ipv6-only` фиксирует IPv6 выхода сразу в обеих конфигурациях. Пример использует адрес из документации. Подставьте адрес, назначенный интерфейсу Exit и доступный с Edge, и свободный порт. В оболочке заключите аргумент с квадратными скобками в кавычки.

```sh
ara node transport render --link "$LINK_ID" --ipv6-only \
  --endpoint '[2001:db8::10]:30443' --socks-port 31172 \
  --server-cert /etc/ara/tls/cert.pem --server-key /etc/ara/tls/key.pem \
  --out "$STAGING_DIR" --json
```

- Без дополнительных параметров команда готовит основной транспорт. Для конкретного профиля используйте `--profile-id "$PROFILE_ID"`. Для связи с резервированием добавьте `--all-alternatives`, чтобы каждый вариант работал только по IPv6. Для отдельного профиля REALITY уберите аргументы сертификата и ключа. Его собственный TLS-сервис должен слушать тот же IPv6 на другом порту.
- Домен в `server_name` остаётся именем TLS для проверки сертификата и SNI. Адрес соединения и привязка слушателя задаются числовым IPv6. Домен вместо адреса, IPv4, IPv4-mapped IPv6, `::`, multicast, адреса с зоной и link-local отклоняются. Для локального теста подходит `[::1]`, для изолированной сети можно указать маршрутизируемый ULA.
- Локальный SOCKS между Edge и его адаптером остаётся на `127.0.0.1`. Клиенты и конечные сайты могут использовать IPv4. При отказе IPv6 этот адаптер не перейдёт на IPv4. Другие выходы и старые адаптеры подчиняются собственным настройкам. Для строгого режима разверните только IPv6-варианты каждого задействованного выхода и проверьте общую политику резервирования.
- Параметр применяется при каждой генерации файлов. Команда не меняет рабочую сеть, DNS и сохранённое имя профиля. Перед развёртыванием проверьте IPv6-маршрут, доступность TCP или UDP на выбранных портах с адреса Edge, привязку слушателя и обмен тестовыми данными. Проверьте отказ при недоступности IPv6 на изолированном стенде.

### Основной и резервные транспорты

В «Сеть» при создании или изменении связи выберите основной профиль выхода и до семи резервных. Стрелки меняют порядок. Профили должны относиться к одному выходному узлу. Можно поставить, например, Hysteria2 первым и VLESS по WebSocket вторым. При снятом флажке «Автопереключение при сбое» используется только первый вариант.

1. Для подготовки нового состава без изменения трафика используйте `render --all-alternatives --profile-ids`. Включите действующие профили и новые варианты. Если убрать `--profile-ids`, команда прочитает сохранённый список. Нужен свежий каталог. Пары файлов в `edge/` и `exit/` содержат секреты. Только `descriptors/<exit>.json` предназначен для защищённого каталога `ARA_TRANSIT_DIR`.
2. Выполните [подготовку, проверки и запуск Edge](FAILOVER_NEXT.md). После установки нового состава нужен перезапуск Edge. Смена порядка и режима внутри уже установленного набора доступна при следующей проверке. Для проверки нового транспорта сначала включите его в список резервных.
3. «Переключить» меняет основной транспорт и включает ручной режим. «Закрепить» оставляет выбранный резервный транспорт основным. Обе команды требуют свежей успешной проверки адаптера. Автоматический режим возвращается к приоритетному профилю после устойчивого восстановления. Сверяйте пометку «Используется» с планом. Действующие соединения остаются на прежнем адаптере.

```sh
ara link add --edge edge-a --exit exit-a --profile-ids "$PRIMARY_ID,$RESERVE_ID" --auto --json

ara node transport render --link "$LINK_ID" --all-alternatives \
  --profile-ids "$PRIMARY_ID,$RESERVE_ID" \
  --endpoint 192.0.2.10:30443 --socks-port 31172 \
  --server-cert /etc/ara/tls/cert.pem --server-key /etc/ara/tls/key.pem \
  --out "$STAGING_DIR" --json

ara link set-profile --id "$LINK_ID" --profile-id "$RESERVE_ID" --json
ara link set-profile --id "$LINK_ID" --profile-ids "$PRIMARY_ID,$RESERVE_ID" --auto --json
```

Команда `set-profile` в CLI меняет план напрямую, даже если Edge отключён. Перед переключением проверьте готовность по данным Edge. Не удаляйте из развёртывания профили, которые ещё есть в списке. Отзыв любого выбранного профиля блокирует управляемую связь. Для штатного удаления сначала уберите его из списка, затем отзовите. Для возврата к старому выпуску восстановите совместимую привязку и конфигурацию, отключите механизм переключения и проверьте прежний маршрут. Таблица `link_transport_options` добавляется без перезаписи старых связей.

## CLI and API

`POST /api/v1/transit-profiles` uses `node_id`, `protocol`, `server_name` and exactly one of `generate_secret: true` or `secret`. The table lists optional fields. Existing profiles default to TLS and raw transport. Save a binding using `POST /api/v1/links/set-profile` with `link_id` and `profile_id`. Inspect the supported combinations in `GET /api/v1/capabilities` or `ara node transport capabilities --json`.

| CLI | API | Values |
|---|---|---|
| `--protocol` | `protocol` | `vless`, `trojan`, `anytls`, `hysteria2` |
| `--security` | `security` | `tls`, `reality` |
| `--stream` | `stream` | `tcp`, `ws`, `grpc`. Omit for Hysteria2 |
| `--ws-path` | `ws_path` | Absolute path, default `/ara` |
| `--grpc-service` | `grpc_service` | Dotted identifier, default `ara.Transit` |
| `--ca-path` | `ca_path` | Optional custom CA file for TLS |
| `--generate-secret` | `generate_secret` | Boolean |
| `--reality-site` | `reality_site` | `local` (default), `google`, `microsoft`, `apple`. CLI also resolves `random` before saving |
| `--reality-handshake-port` | `reality_handshake_port` | Required integer for REALITY |
| `--flow` | `flow` | Optional `xtls-rprx-vision` for transit REALITY |

`POST /api/v1/links` and `POST /api/v1/links/set-profile` accept `profile_ids` in preference order and `auto` for automatic fallback. For creation pass `edge_id`, `exit_id` and `priority`. For changes pass `link_id`. Omit `profile_id` when sending the list. The network transport follows the preferred profile. `GET /api/v1/links` returns the desired selection. An omitted `auto` means manual mode. For a live manual switch, send `link_id`, one selected `profile_id` and `require_ready: true`. The control panel checks the matching Edge observation before applying the plan. Read `GET /api/v1/observed-exits` for the actual active ID and per-adapter probes.

## English

> ARA VPN 0.1.7 supports optional [emergency network paths](EMERGENCY_PATHS.en.md). They preserve the same exit and transport order when all standard paths fail.

Choose a saved node transport independently of client subscriptions. In Network, add an exit profile, confirm its server name and use Advanced for custom paths, trust or credentials. The panel generates a UUID or password by default. To use the CLI, see the example above. Hysteria2 uses UDP and can share an ordered link with TCP alternatives. VLESS and Trojan support TCP, WebSocket and gRPC with TLS. AnyTLS uses raw TCP. REALITY uses VLESS/TCP. Use a distinct TLS port on your own exit, or a fixed Google, Microsoft or Apple site on port 443. A random selection is made once and saved. Check availability from the exit. Generate REALITY profiles through the panel, API or CLI. The exit configuration is the only rendered file containing the generated X25519 private key.

Back up the control DB, secrets, old configs and binding before a switch. Opening a legacy DB adds three columns. The first AnyTLS profile on a legacy DB expands the protocol constraint transactionally and verifies rows and references. Use compatible bindings before a downgrade. Run `render --profile-id` in a fresh staging directory to prepare an independent candidate. Use `--out` to store both files privately. Omit both certificate flags with REALITY. The embedded SOCKS listener is loopback-only.

Check both files with the pinned engine, then stage the exit and adapter in an isolated lab and verify TCP, UDP, exit IP, limits and failure handling. A saved link describes the desired deployment. The operator must install the validated pair during an approved window. For rollback, restore both files and select the former profile or the legacy binding. Verify actual traffic again.

### IPv6-only transit

Use `ara node transport render --ipv6-only` with a quoted numeric endpoint such as `'[2001:db8::10]:30443'`. The example above uses a documentation address. Replace it with an IPv6 address assigned to the exit and reachable from the edge. For a single candidate add `--profile-id`. To pin every staged backup use `--all-alternatives`. Both ends use the same IPv6 literal. The profile keeps its TLS hostname and certificate verification. REALITY also requires its TLS handshake listener on this IPv6 at a separate port.

The renderer rejects DNS names, IPv4, IPv4-mapped IPv6, unspecified, multicast, scoped and link-local addresses in this mode. Numeric ULA addresses and the local test address `::1` are supported. The adapter has no IPv4 alternative for this hop. The local SOCKS socket remains on IPv4 loopback, and final client destinations remain independent. Apply this flag on each render and check all active exits and backup settings if the whole deployment must use IPv6. Confirm reachability and a failed IPv6 path in the lab before deployment.

### Ordered transport alternatives

Choose a primary and up to seven backups from the same foreign exit in Network. Use the arrows to reorder them and the automatic switch checkbox to enable recovery. The default manual mode uses only the first entry. The CLI examples above cover creation, staging, manual pinning and automatic selection. On an existing managed link `--profile-id` promotes the chosen adapter and keeps the remaining order. CLI changes operate on saved settings and can be made offline. Verify current probes before pinning.

Stage the full set in a fresh directory using `render --all-alternatives`. Pass `--profile-ids` to stage a proposed set without modifying the database. Keep every profile currently selected. Listener ports increase from each supplied base in sorted ID order, so reordering alone leaves the mapping unchanged. Membership changes can reassign ports. Protect both sets of configs, verify TCP and UDP and install the single exit descriptor separately. Follow [Edge deployment and rollback](FAILOVER_NEXT.md). After restarting Edge for a new deployment, add newly installed adapters as backups so they can be probed. A fresh successful probe enables one-click pinning for new connections. The automatic mode returns to the preferred adapter after stable recovery. Remove a profile from the selection before revoking it to avoid disabling the managed link.

## Проверки / Tests

```sh
go test ./internal/controlstore ./internal/service ./cmd/ara-control -run 'AnyTLS|TransportV2|PanelTransit|Transit'
ARA_TEST_SING_BOX_PATH=/path/to/sing-box go test ./core/transportprofile -run TestSingBox -v -count=1
```

The optional integration suite runs two real sing-box 1.14.9 processes per case on loopback with temporary keys. It checks TCP echo and two UDP round trips for each of the six TLS VLESS/Trojan combinations, AnyTLS, REALITY and REALITY with Vision. The REALITY handshake uses a local TLS fixture. The IPv6 loopback test also exercises Hysteria2 over UDP, with all ten outer IPv6 transport variants carrying traffic to IPv4 targets. These tests cover local engine pairs. They cannot establish production IPv6 reachability.

Генератор явно задаёт пустой `packet_encoding` для обычного VLESS согласно [реализации sing-box 1.14.9](https://raw.githubusercontent.com/SagerNet/sing-box/v1.14.9/protocol/vless/outbound.go). Между двумя sing-box с Vision используется XUDP, поскольку [реализация VLESS](https://raw.githubusercontent.com/SagerNet/sing-vmess/a0c58542bd9d/vless/service.go) ограничивает обычный UDP для Vision. Описание параметров см. в документации sing-box для [WebSocket и gRPC](https://raw.githubusercontent.com/SagerNet/sing-box/v1.14.9/docs/configuration/shared/v2ray-transport.md), [REALITY](https://raw.githubusercontent.com/SagerNet/sing-box/v1.14.9/docs/configuration/shared/tls.md) и [AnyTLS](https://raw.githubusercontent.com/SagerNet/sing-box/v1.14.9/docs/configuration/outbound/anytls.md).
