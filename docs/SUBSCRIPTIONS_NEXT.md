# Варианты подключения в подписке

**Маршрут определяет, где трафик выйдет в интернет. Протокол определяет, как устройство подключится ко входу.** Для друзей и семьи рекомендуем [один маршрут «По правилам сервера»](USE_CASES.md#как-дать-доступ-близким) с отдельной подпиской на каждого человека. Чтобы в приложении появилась одна конфигурация, отметьте один совместимый протокол.

Если нужен второй способ подключения, добавьте его к тому же маршруту. В примере ниже оба протокола используют одни и те же правила выбора выхода.

## Как выдать только Hysteria2 и AnyTLS

1. Сначала обновите все входные узлы, обслуживающие эту подписку, и панель. Версия 0.1.2 не учитывает ограничения по отдельным протоколам. До обновления сохраните согласованную копию базы, ключей и настроек.
2. В разделе **Сеть → Подключения клиентов** включите Hysteria2 и AnyTLS. Дождитесь подтверждения входного узла. У этих протоколов разные требования к портам. [Проверка портов и настройка REALITY](INGRESS_CLI.md).
3. В разделе **Доступ** выберите подписку, откройте нужный маршрут и оставьте отмеченными **Hysteria2** и **AnyTLS**. Снимите отметки со всех трёх вариантов VLESS и с Trojan. Повторите для других маршрутов этой подписки, если VLESS нужно исключить везде. Сохраните изменения.
4. Передайте пользователю ссылку в формате **Автоматически** или соответствующий QR. В стороннем приложении с поддержкой обоих протоколов обновите подписку. Штатный клиент ARA принимает только VLESS. Если его нет ни на одном маршруте, JSON ARA недоступен.

Кнопка **Все доступные** отмечает готовые варианты текущего маршрута. Можно оставить любое сочетание из шести. Пустой выбор запрещён. У каждого маршрута свой набор, лимит остаётся общим для его вариантов. При изменении состава пользователей общего шлюза возможен краткий перерыв для других клиентов шлюза.

**Существующие подписки.** До изменения выбора действует прежний режим совместимости. Если галочки уже выглядят правильно, нажмите **Разрешить только отмеченные** и сохраните. На обновлённом локальном Edge после применения прав перестанут работать и сохранённые ранее варианты, которые вы исключили. Простой выбор формата при копировании ссылки не меняет права. При утечке ключа отзовите устройство.

## Как добавить REALITY к действующему VLESS

1. Сохраните резервную копию базы, каталога состояния панели, ключей и настроек Edge. На тестовой копии обновите Edge и Control. После перезапуска Edge старые соединения установятся заново. Действующие подписки по умолчанию остаются на TCP + TLS.
2. Откройте **Сеть → Подключения клиентов**, включите REALITY и подтвердите план. Проверьте выделенный TCP-порт и доступ к нему из клиентской сети. Подождите подтверждения от Edge.
3. В разделе **Доступ** откройте нужный маршрут тестовой подписки. Оставьте **TCP · TLS** и отметьте **REALITY**. Сохраните изменения. Перевыпускать ссылку не требуется.
4. На устройстве обновите подписку. Прежние записи остаются в начале списка с прежними именами. В конце появится вариант с пометкой REALITY. Проверьте по очереди оба варианта. Человек, который импортировал одну статическую строку VLESS, сможет пользоваться ей дальше. Для автоматического получения новых вариантов нужна подписка.
5. Чтобы вернуть только TCP, снимите отметку с REALITY. Если шлюз временно недоступен, выбранный TCP останется в выдаче. После восстановления шлюза REALITY снова появится при обновлении, если вы сохранили его в подписке.

Если оставить только REALITY, обычный TCP перестанет выдаваться на этом маршруте. Пользователям ARA 0.1.2 оставляйте TCP до обновления клиента. См. [управление устройством](DEVICE_LINKS_013.md).

### Консоль и API

Точный список задаёт поле `protocols`. Пример для одной конфигурации — `"protocols":"only:hysteria2,anytls"`. Допустимы `tcp`, `ws`, `reality`, `trojan`, `hysteria2`, `anytls`. Поле `transport` можно опустить. В этом режиме сохранённое служебное значение `tcp` не разрешает VLESS. В консоли используйте `--profile policy:edge-a/only:hysteria2,anytls`. При замене передавайте все нужные маршруты.

Прежняя запись через `transport` остаётся доступной для совместимости.

| Значение `transport` | Что получает клиент |
|---|---|
| `tcp` или отсутствует | Прежний VLESS через TLS |
| `ws` | VLESS через WebSocket и TLS, путь `/ara/ws`, ALPN `http/1.1` |
| `both` | Прежний TCP и дополнительный WS |
| `tcp-reality` | Прежний TCP с TLS и дополнительный REALITY без WS |
| `reality` | VLESS через TCP с REALITY на выделенном порту, отпечаток `chrome`, без `flow` |
| `all` | TCP, WS и REALITY для этого маршрута |

Старые наборы без `only:` определяют формат выдачи. Их сохранение без изменений оставляет прежние права.

### Выдача

Передавайте массив `profiles` в `POST /api/v1/subscriptions` или `POST /api/v1/subscriptions/profiles`. JSON штатного клиента содержит конфигурации VLESS.

Формат `?format=links` выдаёт закодированный в Base64 список URI. Параметр `&protocol=` выбирает формат в пределах точного разрешённого набора. Прежние значения `vless`, `vless-trojan`, `vless-hysteria2`, `vless-anytls` и `mixed` сохраняют старую семантику выбора формата. Пустая выдача возвращает HTTP 409.

Для внешних TLS-ссылок нужна публичная цепочка сертификатов и `ARA_SUB_CA=system`. Дополнительные протоколы доступны только для разрешённых маршрутов локального `ARA_LOCAL_SUB_EDGE`. Trojan использует исходный порт TCP, Hysteria2 тот же номер порта UDP, AnyTLS отдельный порт TCP. Каждая дополнительная ссылка выдаётся один раз на маршрут. Профиль `reality` выдаёт только VLESS. Сочетание `all` и `mixed` позволяет получить до шести вариантов.

Для REALITY шлюз публикует в каталоге состояния Control файл `reality-public.json` с правами `0600`. Разрешены только `server_name`, открытый ключ `public_key`, `short_id` из 16 шестнадцатеричных цифр и `ports` с соответствием исходных портов TLS выделенным портам REALITY. При наличии `client-transports-status.json` требуется подтверждение соответствия за последние 15 секунд. Если порт недоступен, `tcp-reality` сохраняет TCP, `all` сохраняет TCP и WS, а `reality` не выдаёт замену. При пустом результате сервер возвращает HTTP 409. Файлы состояния с секретами нельзя раздавать клиентам.

Пример массива для CLI и API

```json
[
  {"kind":"policy","node_id":"edge-a","protocols":"only:hysteria2,anytls"},
  {"kind":"transit","node_id":"exit-a","edge_node_id":"edge-a","protocols":"only:tcp,ws,reality","limit_bytes":1073741824}
]
```

Команды `ara subscription create`, `provision` и `set-profiles` понимают суффиксы `/tcp`, `/ws`, `/both`, `/tcp-reality`, `/reality`, `/all` с необязательным набором протоколов, например `/all+mixed`. При замене передавайте весь массив с именами, лимитами и скоростями, которые нужно сохранить. API и `set-profiles` заменяют все строки. Для совпадающего маршрута пропущенные поля `transport` и `protocols` сохраняют прежние значения. Перед изменением проверьте `ara subscription show --id "$SUB_ID" --json`. Подстановка ниже требует ранее сохранённого массива профилей.

```sh
ara subscription set-profiles --id "$SUB_ID" --profiles-file profiles.json
```

При выборе `direct` на локальном входе CLI проверяет выделенный порт. Если у старой записи в `ara subscription show --id "$SUB_ID" --json` появилось предупреждение `LOCAL_DIRECT_PORT_MISMATCH`, проверьте фактический порт прямого выхода и учёт квоты. Изменение порта меняет ключ учёта. Автоматически такие записи не меняются.

Для новой подписки без дополнительных ограничений профиля можно использовать `--profile policy:edge-a/both --profile transit:exit-a:edge-a/ws`. Указывайте лимиты отдельно. Вывод команды создания содержит секретную ссылку, сохраняйте её в защищённом месте.

При применении каталога клиент ARA берёт первый доступный маршрут устройства. Добавьте к команде `ara follow` параметры `--apply-profile --transport ws`, подставив `tcp` или `reality` при необходимости. Запрошенный транспорт обязателен для выбранного маршрута. Клиент не подменяет его другим выходом. При автоматическом обновлении клиент сохраняет текущий вариант, если тот ещё доступен на первом маршруте. В остальных случаях берётся первый опубликованный вариант, при `both` или `all` это TCP. Настройка начнёт действовать при следующем подключении.

Для VLESS в выдаваемых профилях sing-box явно используется `"packet_encoding": ""` для стандартной команды UDP. Сторонние приложения могут самостоятельно настроить режим пакетирования после импорта URI. Проверяйте ответ UDP через целевой выход. Одного импорта недостаточно.

### Обновление и возврат

До запуска новой панели сохраните резервную копию состояния и согласованную копию SQLite. При открытии базы в `subscription_profiles` добавляются столбцы `transport` и `protocols`, старые строки получают `tcp` и `vless`. Перед возвратом к старому Edge выдайте вариант TCP и обновите устройства. Старые панели при редактировании или переносе подписки могут потерять выбор транспорта. Перенос между панелями проверен автоматическим тестом на двух обновлённых панелях с тестовыми данными. Фактическое соединение проверяйте отдельно.

# Client transport variants

The route controls where traffic exits. The protocol controls how the device reaches the entry. For friends and family, issue [one Server routing rules profile](USE_CASES.en.md#sharing-access-with-friends-and-family) per person. Select a single compatible protocol for one configuration in the app. A second protocol on the same route gives the user another way to connect while keeping the same exit rules.

To add REALITY without replacing an old link, enable it under Network, wait for Edge to confirm the listener, then check both **TCP · TLS** and **REALITY** for one subscription route and refresh the original URL. The export keeps the original TCP names, positions, credentials and ports and appends the new variants. Standalone VLESS imports still work but cannot fetch updates. Keep TCP first for ARA 0.1.2. Expect reconnection during an Edge binary restart.

Upgrade and test the Edge listener before offering WebSocket profiles. Upgrade Control and native ARA clients as well. Earlier ARA importers can ignore WebSocket settings. Existing links, device credentials and ports are unchanged.

Upgrade every serving Edge first. Check any nonempty subset of six options on each local route. For example, `--profile policy:edge-a/only:hysteria2,anytls` or `"protocols":"only:hysteria2,anytls"` grants those two methods only. The native ARA catalog needs VLESS. Without VLESS use a compatible external app. Link filters cannot extend an exact grant. Changing a gateway user list can briefly reconnect other gateway users. Use **Allow only selected options** to enforce the existing choices of an older profile.

Legacy VLESS delivery options remain available. Use `tcp` for the legacy TLS stream, `ws` for WebSocket over TLS at `/ara/ws` with HTTP/1.1, `both` for TCP and WS, `tcp-reality` for the original TCP plus REALITY, `reality` for VLESS/TCP with REALITY on a dedicated port or `all` for all three variants. REALITY uses the Chrome fingerprint and no flow. The variants share one identity, grant and quota. These legacy options only control the exported list. Revoke access through the device or subscription controls.

Add `transport` and `protocols` to each profile in the subscription creation or replacement API, or use CLI suffixes such as `--profile policy:edge-a/all+mixed --profile transit:exit-a:edge-a/ws`. The JSON array above works with `set-profiles --profiles-file`. Replacing the list replaces all routes, labels and limits. Matching existing routes keep their delivery choices when these fields are omitted. Read the current settings first. Keep generated credential links private.

The ARA catalog includes one sing-box configuration per VLESS variant. Use `ara follow` with `--apply-profile --transport ws`, `tcp` or `reality` to require one transport for the first route of the enrolled device. Refresh keeps the selected variant when that route still offers it, otherwise the first available variant wins. Reconnect to use the new settings. ARA sing-box profiles explicitly set plain UDP packet encoding. Verify an actual UDP response after import, since third-party URI clients can choose another packet format.

The Base64 URI export at `?format=links` follows each route’s `protocols` choice of `vless`, `vless-trojan`, `vless-hysteria2`, `vless-anytls` or `mixed`. For legacy routes without `only:`, a link holder can override that choice for the whole export using `&protocol=` with one of those values or `trojan`, `hysteria2`, `anytls` or `trojan-hysteria2`. TLS URIs require `ARA_SUB_CA=system`. Additional protocols require an enabled local listener on an approved route of `ARA_LOCAL_SUB_EDGE`. Trojan shares the TCP port, Hysteria2 uses the same UDP port number and AnyTLS uses a dedicated TCP port. REALITY-only profiles publish VLESS alone. The gateway supplies a private-mode `reality-public.json` file with public client data and port mappings. When gateway status exists its mapping must agree within 15 seconds. Missing REALITY readiness removes that variant without substituting ordinary TCP for a REALITY-only route. An empty export returns HTTP 409.

Back up panel state and take a consistent database snapshot before upgrade. The added columns default to `tcp` and `vless`. Before rolling the Edge back, switch profiles to TCP and refresh clients. Older panels can lose transport preferences during edits or transfers. Automated tests cover database migration, shared quota, two-panel transfer, TLS subscription export, native client selection and CLI parsing. Test real client connections separately.

### Проверка совместимости / Compatibility test

Тест использует временную синтетическую базу и две копии исходников. Данные рабочих подписок не нужны. The test creates a temporary synthetic database using clean stable sources and checks an in-place upgrade, another open on the candidate and a final open on stable. Provide the required Go toolchain and offline module cache.

```sh
python3 tests/upgrade/compatibility.py /path/to/clean/stable-0.1.2
```

### Источники и протоколы · References

- [sing-box 1.14.9, VLESS packet encoding](https://github.com/SagerNet/sing-box/blob/v1.14.9/protocol/vless/outbound.go#L77-L89)
- [XTLS VLESS share URI proposal](https://github.com/XTLS/Xray-core/discussions/716)
- [AnyTLS URI](https://github.com/anytls/anytls-go/blob/main/docs/uri_scheme.md)
- [Hysteria 2 URI](https://v2.hysteria.network/docs/developers/URI-Scheme/)
