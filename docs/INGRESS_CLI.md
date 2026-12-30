# Входы Edge и выходы сети · Edge ingress and exit observations

## Русский

### Автоматическая подготовка входов

Когда Edge и панель работают на одном сервере, Edge может найти каталог панели по `local_panel.database`. Перед запуском проверьте три условия.

1. В каталоге есть `control.db`. Служба Edge может записывать в каталог, а у группы и остальных пользователей права записи нет.
2. Установлен `ara-engine`. Параметры `tls_cert` и `tls_key` указывают на действующий сертификат и его ключ.
3. У сертификата доверенная цепочка и одно подходящее DNS-имя. Если имён несколько, задайте `ARA_GATEWAY_SNI`. Если на сервере несколько внешних адресов, укажите нужный в `ARA_GATEWAY_BIND_IP`.

На первом запуске без сохранённого плана Edge пытается включить Trojan, Hysteria2, AnyTLS и REALITY. Действующий план всегда имеет приоритет, в том числе если вы отключили все дополнительные входы. Переменная `ARA_GATEWAY_AUTO=0` сохраняет ручную настройку. Пустое значение явно заданного `ARA_GATEWAY_DIR` отключает управление. Если каталог задан вручную, поставьте `ARA_GATEWAY_AUTO=1` для автоматического запуска с доверенным сертификатом. При частном центре сертификации примените план вручную.

Перед обновлением проверьте доступ старых устройств. В старом формате подписки выбранный способ экспорта мог не ограничивать вход. Для строгого ограничения сохраните точный список разрешённых протоколов. Для закрытых входов запретите входящие подключения и настройте ручной режим до запуска. ARA не меняет межсетевой экран. Разрешайте только те порты, которые показаны в «Сеть → Подключения клиентов → Порты и адреса».



Команды `ara ingress` работают через API управления. Передайте токен оператора в `ARA_CONTROL_TOKEN` через защищённое окружение процесса. Не вставляйте его в командную строку, URL или журналы. По умолчанию используется `http://127.0.0.1:8080`. Для удалённого управления задайте `ARA_CONTROL_URL` с HTTPS и доверенным сертификатом. Обычный HTTP разрешён только на числовом loopback-адресе. Клиент отклоняет перенаправления.

**Сайт для REALITY** выбирается в разделе «Сеть → Подключения клиентов». По умолчанию это основной TLS-вход. Готовые варианты — Google, Microsoft и Apple. «Выбрать случайно» фиксирует один из этих вариантов. Перед подтверждением проверьте имя. После смены сайта обновите подписки на устройствах. Если у кого-то сохранена статическая ссылка REALITY, передайте её заново. Смена сайта относится ко всему клиентскому входу.

В консоли укажите `--reality-site local`, `google`, `microsoft`, `apple` или `random` в команде `ara ingress plan` при включённом REALITY. План содержит конкретное имя варианта. Проверьте доступность сайта по HTTPS с входного узла. Для клиентского входа Edge проверяет DNS, отбрасывает локальные и служебные адреса и периодически перепроверяет выбранный адрес. Изменение адреса может вызвать перезапуск общего шлюза.

**Если порт занят**, панель покажет `PORT_CONFLICT` и номер порта. При выборе нового диапазона учитывайте закреплённые маршруты, панель, прямой вход, SOCKS и межузловые адаптеры. TCP-вход для VLESS, WebSocket и Trojan общий. Hysteria2 может использовать тот же номер по UDP. В Linux локальная проверка использует сведения о слушающих сокетах из `/proc/net`, если они доступны. Окончательный результат зависит от запуска службы на соответствующем сервере.

1. Сохраните текущие значения `data.current` для отката. Проверьте доступность Edge, состояние выходов и свободные порты. Для управления через API Edge должен публиковать состояние в каталог панели.
2. Укажите полный набор дополнительных протоколов. Базовый порт для пар REALITY и AnyTLS по умолчанию равен 30443, допустимы значения от 1024 до 65400. Hysteria2 использует UDP на номере соответствующего порта TLS. Команда не меняет межсетевой экран.
3. Проверьте настройки в новом файле плана. Файл создаётся с правами `0600` без перезаписи. План действует 120 секунд.

```sh
ara ingress status --json
ara ingress exits --lang ru
ara ingress plan --protocols trojan,anytls,hysteria2,reality --base 30443 --output ingress-plan.json
```

После проверки примените план и через несколько секунд проверьте фактическое состояние.

```sh
ara ingress apply --plan-file ingress-plan.json --json
ara ingress status --lang ru
ara ingress exits --json
```

Ответ `pending` означает, что панель приняла запрос. Сверьте `current`, эффективный флаг `trojan` и карты портов с ожидаемыми значениями. Проверьте подключение клиентом отдельно. В `exits` показан последний результат проверки Edge → Exit. Состояние `stale` и ответ `fresh=false` означают отсутствие актуальной пробы.

Если Edge слушает на всех адресах (`:443`, `0.0.0.0:443` или `[::]:443`), для REALITY, AnyTLS и Hysteria2 при нескольких адресах задайте в окружении службы Edge переменную `ARA_GATEWAY_BIND_IP`. Укажите IP локального интерфейса без порта. Семейство адресов должно совпадать с явно указанным IPv4 или IPv6. Edge проверяет адрес при запуске. Для входов с конкретным IP сохраняется их собственная привязка. После ошибки запуска Edge продолжает публиковать порты TLS и ждёт 30 секунд перед повтором. Изменённый план обрабатывается при следующей проверке.

Для отката создайте новый план с прежними параметрами. Чтобы отключить все дополнительные входы, используйте `ara ingress plan --protocols none --output disable-plan.json` и примените его отдельно. VLESS/TLS остаётся доступным. Статически включённый Trojan также сохраняется.

Протоколы конкретной подписки выбираются отдельно на узле с локальным хранилищем управления. Команда `ara subscription set-profiles --id SUB --profile policy:edge/all+mixed` заменяет весь список маршрутов этой подписки. Для нескольких маршрутов повторите `--profile` или передайте весь массив через `--profiles-file` с полями `transport` и `protocols`. Подставьте фактические идентификаторы.

## English

On a shared host Edge can discover the local control.db and use the packaged engine. With a trusted TLS chain, unambiguous certificate name and bind address, a first start without a saved plan enables the optional listeners. A saved plan always takes precedence. Set `ARA_GATEWAY_AUTO=0` for manual activation. An explicit state directory requires `ARA_GATEWAY_AUTO=1` to opt in. An explicitly empty `ARA_GATEWAY_DIR` disables management. Review legacy access grants before upgrading and restrict incoming ports with the firewall. Edge does not change firewall rules.


For a REALITY ingress use `ara ingress plan` with `--reality-site local|google|microsoft|apple|random`. Random resolves once before the plan is saved. The default uses your existing TLS listener. Refresh all affected clients after changing the name. A port conflict is checked per host, address and TCP or UDP. Verify the actual bind on the target machine.

Use a protected process environment to supply the operator's `ARA_CONTROL_TOKEN`. Keep credentials out of command arguments, URLs and logs. The default control origin is `http://127.0.0.1:8080`. Set `ARA_CONTROL_URL` to an HTTPS endpoint with a trusted certificate for remote use. Cleartext HTTP is limited to loopback IP literals. Redirects are disabled.

Use the commands above with `--lang en` or `--json`. Record `status` → `data.current` before making changes. Edge must publish its status to the control state directory. Review available ports and firewall rules first. The plan replaces the full set of optional listeners. REALITY and AnyTLS use port pairs starting at `--base` (1024–65400, default 30443). Hysteria2 uses UDP on each TLS port number. Firewall rules are unchanged.

Review the new mode-0600 file from `plan --output`. The client refuses to overwrite an existing file. Apply within 120 seconds. A `pending` response acknowledges the request. Recheck `status` after several seconds, compare active ports and test a real client connection. `exits` reports Edge → Exit probes and adapter selection. Treat `stale` or `fresh=false` as unavailable observations.

For wildcard TLS addresses (`:443`, `0.0.0.0:443` or `[::]:443`), if the host has several matching addresses, set `ARA_GATEWAY_BIND_IP` in the Edge service environment before enabling REALITY, AnyTLS or Hysteria2. Supply one IP assigned to a local interface, without a port, matching any explicit IPv4 or IPv6 family. Edge validates it on startup. Listeners with explicit IPs retain their own bindings. On startup failure Edge keeps reporting TLS ports and delays retries by 30 seconds. Changed plans are processed on the next poll.

For rollback, plan and apply the previous settings again. Use `--protocols none` to disable the optional listeners. VLESS/TLS and any statically enabled Trojan remain active. Choose subscription profiles separately on the control host with `ara subscription set-profiles`. Supply the complete route list using repeatable `--profile` options (for example `policy:edge/all+mixed`) or a JSON array with per-route `transport` and `protocols` via `--profiles-file`.

## Автоматизация · Automation

`apply --plan-file` принимает также полный ответ `plan --json`. Параметр `--expected-hash` позволяет отдельно сверить одобренный хеш. Сервер проверяет хеш, срок действия, исходные настройки и порты TLS. При `PLAN_STALE` или `PLAN_EXPIRED` пересмотрите состояние и подготовьте новый план.

`apply --plan-file` also accepts an entire `plan --json` success envelope. Pass `--expected-hash` to pin the separately reviewed hash. The server validates the hash, expiry, original settings and TLS ports. On `PLAN_STALE` or `PLAN_EXPIRED`, review the current state and create a fresh plan.

## Как связать вход с панелью · Connecting Edge and Control

В этой сборке дополнительные протоколы включаются на входе с локальной панелью. Проверьте параметры обеих служб. Замените примеры путей и имён своими. Имя SNI должно соответствовать действующему сертификату входа.

| Где задать | Настройка | Для чего нужна |
|---|---|---|
| Control | `ARA_LOCAL_SUB_EDGE=entry` | ID местного входа из списка нод |
| Control | `ARA_MONITOR_EDGE_STATUS=/var/lib/ara-edge/status.json` | Тот же файл, что `status_file` в Edge. У Control должен быть доступ на чтение |
| Control | `ARA_SUB_CA=system` | Только если клиентам доступен публично доверенный сертификат |
| Edge | `ARA_GATEWAY_DIR=/var/lib/ara-control` | Фактический каталог состояния локального Control, где создаются запросы и подтверждения |
| Edge | `ARA_GATEWAY_BIN=/usr/lib/ara/sing-box` | Путь к движку из ara-engine |
| Edge | `ARA_GATEWAY_SNI=edge.example` | Имя входа, покрытое сертификатом |
| Edge | `ARA_GATEWAY_CA` | При частном центре сертификации задайте путь к доверенному PEM для соединения с Edge |

В edge.json укажите в `local_panel` поля `database` с абсолютным путём к SQLite Control, `edge_id` с ID входа и `owner` с ID панели. Поле `state_dir` самого Edge остаётся отдельным.

Файлы конфигурации локального шлюза и подтверждений закрыты правами 0600. Стенд использует один изолированный непривилегированный аккаунт для Control и Edge. Штатные службы пакетов работают под разными пользователями и с отдельными ограничениями записи systemd. Установка пакетов сама по себе не даёт им совместного доступа. Проверьте выбранную схему изоляции отдельно. Не открывайте базу или каталоги ключей всем пользователям. Если исходный режим доступа не согласован, оставьте дополнительные входы выключенными.

The table above lists the Edge and Control environment variables. Use the actual ingress ID, certificate name and paths. Point Edge `local_panel.database` at the local Control SQLite database, with matching `edge_id` and panel `owner`. Keep the Edge state directory separate. The optional gateway exchanges private 0600 files with local Control. The tests used one isolated unprivileged user. The default Debian service accounts and systemd write restrictions are separate. Verify a deliberate local deployment model before enabling the gateway. Never make keys or the database world-readable.
