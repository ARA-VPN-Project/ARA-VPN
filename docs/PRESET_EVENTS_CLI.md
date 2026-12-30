# Пресеты и журнал нод в CLI / Presets and node events

Сначала проверьте, к какой панели вы обращаетесь. Без `ARA_CONTROL_URL` команда использует `http://127.0.0.1:8080`. Для удалённой панели укажите HTTPS-адрес. Передайте `ARA_CONTROL_TOKEN` через защищённое окружение оператора. В аргументах команд токен может попасть в историю терминала.

## Просмотр

```sh
ara node-events --limit 20
ara node events --node exit-a --source adapter --json
ara node-events --source report --limit 10 --json
ara presets list
ara presets list --pack ai-full --json
ara policy presets list --pack games
```

Записи отсортированы от новых к старым. Фильтры применяются до ограничения числа событий. Источник `edge` обозначает наблюдения входной ноды, `adapter` относится к отдельному транспорту, `report` содержит события из отчётов выходной ноды. Наличие записи в истории само по себе не подтверждает текущее состояние. Свежие проверки доступны через `ara ingress exits --json`.

## Обмен событиями между связанными панелями

Оба разрешения изначально выключены. Проверьте перечень связанных панелей командой `ara node-events links --json`. Для чтения удалённых событий нужны разрешения с двух сторон. Указывайте оба флага при каждом изменении. Команда `set-link` сразу сохраняет настройку на панели, указанной в `ARA_CONTROL_URL`.

На передающей панели разрешите конкретному получателю запрашивать её события.

```sh
ara node-events set-link --peer receiver --share true --receive false
```

На принимающей панели укажите идентификатор отправителя и HTTPS-адрес панели без пути, параметров и встроенных учётных данных. Замените примеры на собственные адреса и идентификаторы.

```sh
ara node-events set-link --peer sender --share false --receive true --origin https://panel.example
ara node-events --peer sender --limit 20 --json
```

Команда с `--peer` запрашивает до 128 последних событий через свою панель. Снимок содержит идентификаторы отправителя и получателя, время и отфильтрованные записи. Проверку подписи выполняет панель. CLI отправляет токен только панели управления. Чужие события не попадают в локальный журнал.

Чтобы закрыть оба направления на текущей панели, укажите её партнёра и выключите оба разрешения.

```sh
ara node-events set-link --peer sender --share false --receive false
```

## Локальный черновик

```sh
ara presets draft --pack mainstream --output routes-mainstream.json --json
ara presets draft --pack games,ai-full --ids github,docker --output routes-selected.json
ara policy validate --file routes-selected.json
```

Выберите пакет через `--pack`, отдельные идентификаторы через `--ids` или оба варианта. Списки разделяются запятыми. Совпадения объединяются в порядке каталога. Неизвестные имена отклоняются. Пакет `mainstream` выбирает зарубежные сервисы без категории 18+. В `maximum` входят также сервисы 18+. Оба пакета сохраняют уже действующие правила и не добавляют пакет локального прямого доступа.

Команда читает действующую политику, получает от панели результат объединения, проверяет сохранение исходных правил, их порядка и ревизии. Кандидат записывается в новый файл с правами `0600`. Путь должен быть свободен. Файл содержит политику целиком и может включать частные имена из текущей конфигурации. В JSON-ответ CLI попадают только данные об операции. Команда `ara presets plan` является синонимом `draft`. Обе команды оставляют действующую политику без изменений. Если ревизия панели изменилась, пересоберите черновик в новый файл и сравните изменения.

## English

Set the operator environment variables `ARA_CONTROL_URL` and `ARA_CONTROL_TOKEN`. Remote origins require HTTPS. The default control origin is the HTTP loopback address above. Never pass the bearer token in arguments.

The commands above show the most recent node events, filter by node or source and list available routing presets. The three event sources are `edge`, `adapter` and `report`. Use `ara ingress exits --json` for current observations. Select one or more catalog packs and individual IDs using comma-separated values. `mainstream` excludes the adult category. `maximum` includes it. Neither selection removes existing rules. `presets draft` and its alias `presets plan` create an exclusive local policy file with mode `0600` for review. They never publish changes. Rebuild the draft if the active policy revision has changed.


### Linked panels

Run `ara node-events links` to see current grants. Both directions default to off. The `set-link` command immediately replaces the two event permissions on the configured control panel. Specify both booleans. On the source panel, enable `--share true` for the receiving peer. On the receiver, enable `--receive true` for the source and supply the source’s HTTPS origin without a path, credentials or query. Omit the origin when receiving is disabled. Use `ara node-events --peer ID` to request a signed snapshot through your control panel. Set both flags to false to disable the exchange on that panel.
