# ARA VPN 0.1.6 · Первый час / First hour

[Установка](GETTING_STARTED.md) · [Installation](GETTING_STARTED.en.md) · [Русский](#русский) · [English](#english) · [Команды / Commands](#commands)

## Русский

**Цель первого часа** — подключить одно тестовое устройство, увидеть фактический выход и проверить возврат данных по TCP и UDP. Для первой проверки достаточно одного рабочего маршрута и обычного VLESS через TLS. Остальные функции включайте по одной.

**Устройство → вход Edge → выход Exit → сайт** — так проходит запрос через VPN. Панель Control управляет правами и настройками. Подписка определяет, какие варианты получит устройство. Канал между Edge и Exit настраивается отдельно. Например, телефон может подключаться по WebSocket, а Edge передавать трафик на выход по VLESS/TLS.

### 0–10 минут · Определите, что уже установлено

- [ ] Если установлен CLI, проверьте `ara version --json` и `ara help`. Для выхода только с движком выполните `dpkg-query -W ara-engine`. Установщик 0.1.6 рассчитан на Debian amd64, arm64 и armhf. Для просмотра ролей выполните `sh release/install.sh --dry-run`.
- [ ] Для новой установки начните с [выбора ролей](INSTALL_ROLES.md). На первом сервере обычно нужны панель и вход (`server`), на втором — выход (`exit`). Роль `exit-site` добавляет CLI для отдельной HTTPS-страницы. Для первоначальной настройки панели вместе с CLI нужен режим `--setup-panel`. После установки пакетов настройте канал и запустите службы отдельно.
- [ ] На работающей системе сохраните конфигурации, согласованную резервную копию SQLite, действующие порты и привязки. Оставьте открытым независимый канал управления. [Обновление](RELEASE_0.1.6.md) перезапускает активные службы при замене их программ. Выберите время, когда клиенты смогут переподключиться. Не отправляйте в чат ссылки подписок, конфигурации с ключами и журналы целиком.

### 10–25 минут · Проверьте путь до выхода

- [ ] На главном сервере откройте «Сеть». Сверьте ID входа, выхода и связи. Для новой пары следуйте [инструкции по транспортам](TRANSIT_NEXT.md). После создания профиля подготовьте два файла, проверьте их и разверните каждый на своём узле. Адаптер SOCKS доступен только локально на Edge.
- [ ] Выполните блок **A** ниже. В `ingress exits --json` ищите `data.fresh=true` и `state=healthy` у нужного узла. При нескольких адаптерах поле `transit.active` показывает фактически используемый профиль. `preferred` показывает приоритет.
- [ ] Сверьте время пробы. Она проверяет контрольный HTTP-запрос по TCP. Для проверки UDP понадобится отдельный ответ на датаграмму.

### 25–45 минут · Подключите одно устройство

- [ ] Создайте тестовую подписку с небольшим лимитом и одним маршрутом. Для выбора по правилам сервера возьмите профиль политики. Для выхода через конкретный узел — профиль с привязкой к нему. Сохраните ссылку в защищённом месте.
- [ ] Импортируйте подписку в клиент и подключитесь. Проверьте фактический внешний IP на своём контрольном сервисе, разрешение имён и открытие страницы. Сделайте запрос к контролируемому UDP-эхо-сервису через тот же профиль. Сверьте полученные байты с отправленными и проверьте, что расход подписки вырос.
- [ ] Чтобы добавить REALITY и сохранить обычный VLESS, отметьте **TCP · TLS** и **REALITY** на маршруте. Обновите прежнюю ссылку в приложении и попробуйте оба варианта. [Пошаговая инструкция](SUBSCRIPTIONS_NEXT.md).
- [ ] Если нужен второй вариант подключения, в одной строке тестовой подписки отметьте **TCP · TLS** и **WebSocket · TLS**. Обновите ссылку в приложении и подключитесь заново. Для WebSocket нужен путь `/ara/ws`. У вариантов общие права устройства и квота. См. [варианты подписок](SUBSCRIPTIONS_NEXT.md).
- [ ] Для второго телефона используйте «Добавить устройство». Чтобы снова показать QR, выберите «Ссылка устройства». См. [просмотр, перевыпуск и отзыв](DEVICE_LINKS_013.md).

- [ ] Для подписки без VLESS на всех маршрутах оставьте только нужные протоколы. Сначала обновите все входные узлы и проверьте поддержку клиентом. [Пример с Hysteria2 и AnyTLS](SUBSCRIPTIONS_NEXT.md).

### 45–60 минут · Попробуйте одну дополнительную функцию

| Задача | Первый шаг | Как проверить |
|---|---|---|
| Добавить протоколы для клиентов | [Подготовьте входы](INGRESS_CLI.md) и изучите блок **B** | Сверьте реальные порты, затем обновите тестовую подписку и подключитесь |
| Подготовить резерв того же выхода | [Разверните адаптеры](FAILOVER_NEXT.md) на стенде | Сверьте `active`, откройте новое соединение, повторите тест IP и UDP |
| Добавить набор доменов | Создайте [черновик правил](PRESET_EVENTS_CLI.md) из блока **C** | Сравните с текущей политикой и проверьте исключения. Черновик остаётся локальным |
| Разобраться в сбое | Откройте [историю событий](NODE_EVENTS.md) и сопоставьте её со свежей пробой | `edge` обозначает выход, `adapter` — транспорт, `report` — [сводку службы на Exit](EXIT_REPORT.md) |
| Разместить страницу на Exit | Сделайте [предпросмотр сайта](EXIT_SITE.md) из блока **D** | После отдельного запуска проверьте HTTPS и ответ 404 у пути управления |
| Использовать IPv6 | Выберите [канал Edge → Exit](TRANSIT_NEXT.md) или [связь панелей](FEDERATION_IPV6.md) | Проверьте адрес фактического соединения для выбранного канала. Эти настройки независимы |

**Два независимых варианта IPv6.** Для канала от Edge к Exit при подготовке конфигураций используйте `--ipv6-only` и числовой адрес вида `--endpoint '[2001:db8::10]:30443'`. Имя TLS берите из сертификата. Для запросов между панелями задайте `ARA_FEDERATION_IPV6_ONLY=1` в окружении отправителя. Для двустороннего обмена настройте обе службы Control. Сначала убедитесь, что у адресата есть рабочий IPv6 и DNS-запись AAAA, если используется имя.

**События между панелями.** Обмен по умолчанию выключен даже у связанных панелей. Для одностороннего чтения из A в B на A разрешите выдачу панели B, а на B разрешите чтение у A. На B укажите HTTPS-адрес A без пути. Блок **E** сохраняет права сразу. Удалённая история остаётся у источника.

**Если проверка не прошла**

- `offline` в `ingress status` означает отсутствие свежего состояния дополнительных входов. Проверьте `ARA_LOCAL_SUB_EDGE` на Control, каталог `ARA_GATEWAY_DIR` на Edge и доступ служб к общим файлам. Для внешнего движка нужны `ARA_GATEWAY_BIN` и `ARA_GATEWAY_SNI`. При привязке TLS ко всем интерфейсам задайте конкретный локальный `ARA_GATEWAY_BIND_IP`.
- При `fresh=false` или `stale` проверьте файл состояния Edge, параметр `ARA_MONITOR_EDGE_STATUS` на Control и часы обоих узлов. При `pending` подождите несколько секунд и повторите проверку. При устаревшем плане создайте новый. При `bind_failed` сверьте занятые порты через `ss -lntup`. Выберите свободные порты для теста, сохранив работающие службы.
- Если страницы открываются, а UDP молчит, проверьте режим клиента, пересылку UDP на каждом участке и обратный трафик. Hysteria2 требует UDP до сервера. Обычный VLESS/TLS переносит датаграммы внутри TCP. Проверьте реальный ответ эхо-сервиса. Для изолированной проверки см. блок **F**.
- Для возврата переключите тестовую подписку на TCP, обновите клиент, восстановите прежний набор входов новым планом и прежнюю привязку выхода. Удаление варианта из выдачи меняет список подключений. Чтобы отозвать доступ, уберите право на сам маршрут или отзовите устройство. Снова проверьте управление, IP, DNS, TCP и UDP.

## English

**First-hour goal** — connect one test device, identify the actual exit and get data back over both TCP and UDP. Start with one working route using VLESS over TLS. Add one feature at a time.

**Device → Edge → Exit → destination** is the traffic path. Control manages permissions and settings. The subscription lists connection options for a device. Edge can use a separate transport to Exit, so a phone using WebSocket can still reach an Exit over VLESS/TLS.

### 0–10 minutes · Identify the installation

- [ ] If the CLI is installed, run `ara version --json` and `ara help`. On an engine-only exit, run `dpkg-query -W ara-engine`. The 0.1.6 installer targets Debian amd64, arm64 and armhf. Run `sh release/install.sh --dry-run` to preview roles.
- [ ] For a new installation, [choose roles](INSTALL_ROLES.md). A common pair is `server` for the main Control and Edge machine and `exit` for the second host. Choose `exit-site` for the optional HTTPS site tools. Use `--setup-panel` for first-time panel setup with the CLI. Configure and start the transport services separately after installing packages.
- [ ] For an existing installation, save a consistent SQLite backup, configurations, listener ports and link assignments. Keep independent administrator access open. Test the [upgrade](GETTING_STARTED.en.md#upgrade-an-existing-node) in isolation first. Schedule a maintenance window because running services may restart. Keep subscription URLs, keys and complete logs private.

### 10–25 minutes · Check the exit path

- [ ] In Network, match the Edge, Exit and link IDs. For a new link, [prepare both transport files](TRANSIT_NEXT.md). Check each configuration on its own host and start the services. Keep the Edge SOCKS adapter on loopback.
- [ ] Use **A** below. Look for `data.fresh=true` and a recent `state=healthy` on the intended Exit. Where several adapters exist, compare the selected `transit.active` with the preferred profile in `preferred`. This HTTP probe covers TCP.

### 25–45 minutes · Connect one device

- [ ] Create one test subscription with a small quota. Select policy routing for server rules or a pinned route for one specific Exit. Keep the subscription link private.
- [ ] Import and connect. Check the observed public IP at a controlled endpoint, resolve a hostname and load a page. Send a datagram through the same profile to a controlled UDP echo service and compare the reply byte for byte. Check that usage increased.
- [ ] To add REALITY to existing VLESS, check **TCP · TLS** and **REALITY** and refresh the same URL. [Check both variants](SUBSCRIPTIONS_NEXT.md).
- [ ] For a second client option select `both` for TCP and WebSocket on this test route. Refresh and reconnect. WebSocket uses `/ara/ws`. Options share the device identity, grant and quota. See [subscription options](SUBSCRIPTIONS_NEXT.md).
- [ ] For another phone, use **Add device**. To display the QR again, use **Device link**. See [view, reissue and revoke](DEVICE_LINKS_013.md).

### 45–60 minutes · Try one addition

| Goal | Start here | Evidence |
|---|---|---|
| Add client protocols | [Prepare listeners](INGRESS_CLI.md) and review **B** | Check actual ports, refresh the subscription and connect |
| Add a backup to the same Exit | [Stage adapters](FAILOVER_NEXT.md) in the lab | Verify `active`, then open a fresh connection and repeat the IP and UDP tests |
| Select domain packs | Create a [local draft](PRESET_EVENTS_CLI.md) with **C** | Compare it with the current policy and check exclusions before approval |
| Investigate an incident | Compare [event history](NODE_EVENTS.md) with a fresh probe | `edge` observes an Exit, `adapter` a transport and `report` an [Exit service summary](EXIT_REPORT.md) |
| Host a landing page | [Preview an isolated site](EXIT_SITE.md) with **D** | After separate startup verify HTTPS and 404 for a management path |
| Use IPv6 | Choose [Edge → Exit](TRANSIT_NEXT.md) or [panel federation](FEDERATION_IPV6.md) | Check the actual peer address on the selected link. The settings are independent |

**Two independent IPv6 options.** For Edge → Exit, render with `--ipv6-only` and a numeric address such as `--endpoint '[2001:db8::10]:30443'`, retaining the TLS certificate name. For federation, set `ARA_FEDERATION_IPV6_ONLY=1` in the calling process after confirming working IPv6 connectivity and an AAAA record when using a hostname. Set it on both Control services for both directions.

**Between panels.** Both event permissions default to off, even for linked peers. For one-way visibility from A to B, A shares with B and B receives from A using A’s HTTPS origin. **E** saves permissions immediately. Remote history stays on its source panel.

**Troubleshooting**

- For `ingress status` → `offline`, check `ARA_LOCAL_SUB_EDGE` on Control, `ARA_GATEWAY_DIR` on Edge and access to shared status files. Configure `ARA_GATEWAY_BIN` and `ARA_GATEWAY_SNI` for the external engine. Wildcard TLS listeners need a specific local `ARA_GATEWAY_BIND_IP`.
- For `fresh=false` or `stale`, check Edge status output, `ARA_MONITOR_EDGE_STATUS` on Control and both clocks. For `pending`, wait several seconds and recheck. Regenerate stale plans. For `bind_failed`, inspect `ss -lntup` and choose free test ports while keeping existing services running.
- If web traffic works but UDP fails, inspect the client packet mode, each forwarding hop and the return path. Hysteria2 needs UDP to its listener. VLESS/TLS can carry datagrams inside TCP. Confirm with a real echo reply. See **F** for an isolated test.
- To roll back, restore TCP delivery, refresh the client, plan the old listener set again and restore the old exit assignment. Hiding an export option changes what users see. To withdraw access, revoke the route grant or device. Recheck management, IP, DNS, TCP and UDP.

## Commands

Выполняйте блоки по отдельности. Для управления через API задайте `ARA_CONTROL_URL` и передайте `ARA_CONTROL_TOKEN` через защищённое окружение. Для удалённой панели нужен HTTPS. Примеры с `.example` и условными ID замените своими данными.

Run each block separately. Supply `ARA_CONTROL_URL` and `ARA_CONTROL_TOKEN` via a protected operator environment for API commands. Remote panels require HTTPS. Replace example hosts and IDs.

### A · Проверка без изменений / Read-only checks

Из корня проверенных исходников, без загрузки пакетов / From verified sources, without downloading packages

```sh
sh release/install.sh --dry-run server
sh release/install.sh --dry-run exit
```

В настроенной консоли оператора / In a configured operator shell

```sh
ara version --json
ara ingress status --json
ara ingress exits --json
ara node-events --limit 10
```

### B · План входов / Listener plan

Пример полного набора. Сохраните прежний `data.current` и проверьте свободные порты. / Example full replacement. Save the previous `data.current` and check for free ports first.

```sh
ara ingress plan --protocols trojan,anytls,hysteria2,reality --base 30443 --output trial.json
```

Только после проверки файла, в пределах 120 секунд / Only after reviewing the file, within 120 seconds

```sh
ara ingress apply --plan-file trial.json --json
ara ingress status --json
```

### C · Черновик правил / Policy draft

```sh
ara presets list --pack games
ara presets draft --pack games,ai-full --output trial-routes.json
ara policy validate --file trial-routes.json
```

Черновик может содержать частные имена. Пакет `mainstream` исключает категорию 18+, а `maximum` включает её. См. [источники пресетов](PRESET_SOURCES.md). / Keep drafts private. The `mainstream` pack excludes the adult category and `maximum` includes it. See [preset sources](PRESET_SOURCES.md).

### D · Проверки на Exit / Exit checks

Выполняйте только команды для настроенных функций. Пакет роли `exit` содержит только движок. Для этих команд нужен CLI `ara`. / Run only the checks you have configured. The `exit` role ships just the engine. These checks require the `ara` CLI.

```sh
ara site preview --config /etc/ara-site/site.json --output preview.html --lang ru
ara site check --config /etc/ara-site/site.json --json
ara report send --dry-run --config /etc/ara-report/report.json --json
```

### E · Только A → B / A to B only

Сначала на A с правами оператора A / First on A using A’s operator credentials

```sh
ara node-events links
ara node-events set-link --peer panel-b --share true --receive false
```

Затем на B с правами оператора B / Then on B using B’s operator credentials

```sh
ara node-events links
ara node-events set-link --peer panel-a --share false --receive true --origin https://panel-a.example
ara node-events --peer panel-a --limit 10 --json
```

Для отключения на каждой панели повторите `set-link` с ID другой панели, флагами `--share false --receive false` и без `--origin`. / To disable, repeat `set-link` on each side with its peer’s ID, `--share false --receive false` and no `--origin`.

### F · Проверка без рабочих ключей / Test without live credentials

На изолированном стенде Debian с Python 3 и OpenSSL укажите пути к тестовым бинарным файлам в переменных `ARA_EDGE_BIN`, `ARA_TEST_SING_BOX_PATH` (1.14.9) и `ARA_TEST_XRAY_PATH` (26.11.9). Из корня проекта выполните команды ниже. [Первый тест](../tests/transport/ingress_next.py) проверяет ответы TCP и UDP, [второй](../tests/transport/revoke_next.py) — закрытие соединений отозванного маршрута при сохранении второго маршрута. Оба используют временные данные и адреса loopback.

On an isolated Debian host with Python 3 and OpenSSL, set `ARA_EDGE_BIN`, `ARA_TEST_SING_BOX_PATH` (1.14.9) and `ARA_TEST_XRAY_PATH` (26.11.9) to the test binaries. From the project root, run the TCP/UDP echo suite followed by the route withdrawal test. Both use temporary data and loopback addresses.

```sh
python3 tests/transport/ingress_next.py
python3 tests/transport/revoke_next.py
```

Успех на стенде подтверждает локальную цепочку. Повторите проверку на реальном клиенте с нужным маршрутом, особенно для MikroTik. / A passing lab run confirms the local chain. Repeat the check from the intended client and route, especially with MikroTik.
