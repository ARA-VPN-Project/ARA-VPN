# Переключение транспортов одного выхода

Если Hysteria2 по UDP перестала отвечать, Edge может продолжить работу с тем же сервером по Trojan или AnyTLS через TCP. Порядок задаётся на связи между узлами. Для проверки откройте новое соединение и сверьте адрес выхода.

В 0.1.7 можно отдельно настроить [резерв на случай потери всех каналов](EMERGENCY_PATHS.md). Для этого оставьте поле `backbone` в объекте выхода пустым. Оно относится к прежней привязке выхода к одному интерфейсу.

## Подготовка стенда

Функция выключена, пока в окружении службы Edge нет `ARA_TRANSIT_DIR`. Нужны обновлённые Control и Edge на одной машине, настроенный `local_panel` и существующая связь с выходом типа `foreign`. Для выхода с привязкой к сетевому интерфейсу `backbone` этот механизм недоступен. Остальные выходы продолжают работать по прежней схеме.

1. Сохраните согласованную резервную копию базы, настройки обеих служб, ID связи и список активных профилей. Для возвращения к прежней конфигурации оставьте старые порты доступными. Подготовьте [профили транспорта](TRANSIT_NEXT.md) на одном выходе. Поддерживаются от одного до восьми профилей на связь.
2. Сформируйте параллельные пары в новом каталоге с правами `0700`. Включите действующий профиль и все резервные варианты. У старой связи без ID профиля сначала создайте и проверьте отдельный явный профиль, затем назначьте его до включения функции. Пример использует адрес из документации, укажите собственный адрес тестового выхода.

```sh
ara node transport render --link "$LINK_ID" --all-alternatives \
  --profile-ids "$PRIMARY_ID,$RESERVE_ID" \
  --endpoint 192.0.2.10:30443 --socks-port 31172 \
  --server-cert /etc/ara/tls/cert.pem --server-key /etc/ara/tls/key.pem \
  --out "$STAGING_DIR" --json
```

3. Команда подготовки сохраняет текущий порядок в базе без изменений. Проверьте конфигурации из каталогов `exit/` и `edge/` с помощью `sing-box check -c` на соответствующих хостах. Эти файлы содержат секреты. Запустите каждый конфигурационный файл отдельным процессом. Сначала поднимите входы Exit, затем соответствующие локальные SOCKS-адаптеры Edge. Порты назначаются последовательно в порядке ID профиля. При изменении состава проверьте номера заново. Разрешите нужные входы на Exit с адреса Edge. SOCKS-адаптеры слушают только `127.0.0.1`. Для каждого проверьте адрес фактического выхода, HTTP-ответ его контрольного сервиса и двусторонний UDP.
4. На Edge установите только `descriptors/<exit>.json` в выделенный каталог. Укажите его абсолютный путь в `ARA_TRANSIT_DIR` службы Edge. Каталог и файлы должны принадлежать root или пользователю Edge. Запретите запись группе и остальным, например `0750` для каталога и `0640` для файлов с группой Edge. Не давайте процессу панели прав на изменение каталога. Файлы должны быть обычными, без символических ссылок. Слушатели из списка обязаны быть уникальными, каждый на `127.0.0.1` с портом от 1024. Один выход соответствует одной связи. Для нового состава перезапустите Edge в согласованное окно.
5. Сверьте `nodes[].transit.approved_profile_ids` с подготовленными ID и проверьте `active`. Только после этого включите автопереключение или выберите профиль вручную. Порядок в базе перечитывается при следующем цикле проверки.

## Выбор транспорта

Автоматический режим с приоритетом первого профиля

```sh
ara link set-profile --id "$LINK_ID" --profile-ids "$PRIMARY_ID,$RESERVE_ID" --auto
```

Ручной выбор одного подготовленного профиля

```sh
ara link set-profile --id "$LINK_ID" --profile-id "$RESERVE_ID"
```

В обоих режимах Edge проверяет все профили из выбранного списка параллельно через их собственные SOCKS-адаптеры. Он запрашивает `/canary.txt` по TCP у настроенного на выходе `probe_addr` и проверяет код HTTP 200 и маркер `probe_expect` в ответе. По умолчанию ожидается `CANARY`. Успешная проверка не доказывает прохождение UDP. Для этого проверьте реальный ответ на датаграмму. Режимы действуют на новые TCP-соединения, UDP-ассоциации и разрешение имён в сети выхода. Уже открытое соединение остаётся на прежнем адаптере. При его обрыве клиенту нужно подключиться заново.

- При первой ошибке адаптер исключается. В автоматическом режиме выбирается первый здоровый вариант из списка. В ручном режиме резерв сам не включится.
- Для возврата после отказа нужны две успешные проверки и период без ошибок, по умолчанию 30 секунд. Период задаёт `stability_window_s`. Ошибка в этот период запускает восстановление заново. Ошибка аутентификации или TLS, распознанная проверкой, помещает адаптер в карантин до исправления и перезапуска Edge.
- Если список содержит неподготовленный ID, профиль другого выхода, отозванный профиль или связь, либо база недоступна, выход помечается `invalid_config`. Проверка старше 15 секунд считается устаревшей. Edge отказывается использовать неподтверждённое соединение или прежний статический адрес этого выхода. При недоступности всего выхода действует уже заданная политика маршрутизации, включая её правила резервирования между странами.
- В `nodes[].transit` поле `preferred` показывает первый профиль, `active` показывает фактический выбор или пустую строку. В `reason` указывается `primary`, `manual`, `failover`, `recovering`, `unavailable`, `invalid_config` или `stale`. В `adapters[]` видны ID, состояние, время и длительность проверки в миллисекундах, при ошибке её тип. Проверьте свежесть самого файла статуса по `generated_at`.

## Проверка и возврат

На стенде отключите основной адаптер, убедитесь в переходе на резерв по `active` и проверьте TCP, UDP, тот же IP выхода, DNS, ограничения подписки и доступ к управлению. Восстановите основной адаптер и дождитесь окна стабильности. Проверьте ручной режим. Для быстрого возврата выберите прежний подготовленный профиль. Для полного отключения восстановите старую привязку, статическую конфигурацию и адаптеры, уберите `ARA_TRANSIT_DIR` из службы, перезапустите Edge в согласованное окно и проверьте оба направления трафика. Удаление файла на работающем узле не меняет загруженный список.

## English

The optional Edge selector works with a co-located control database, a foreign exit and a single explicit link. It leaves backbone bindings alone. When `ARA_TRANSIT_DIR` is unset there is no change to legacy operation. Back up the database, service definitions, previous binding and adapters. Follow [node transport setup](TRANSIT_NEXT.md), then run the first command above in a new private staging directory. Include the current and reserve profile IDs from the same exit. Staging preserves the active selection. Check each sensitive sing-box configuration, deploy each exit listener and its loopback adapter as separate processes and verify both TCP and UDP. Ports follow sorted profile IDs. Recheck them when membership changes.

Install only `descriptors/<exit>.json` in a dedicated absolute `ARA_TRANSIT_DIR` on Edge. Use root or Edge ownership, no group or world write, regular files only and no write access for the panel. Every adapter must have a unique `127.0.0.1` port of at least 1024. Restart Edge to load the approved list. Verify `nodes[].transit.approved_profile_ids` and `active`. Use the second command above for automatic selection, or the third for manual selection. An ordered list supports up to eight IDs. Database order and revocations are checked on each probe cycle.

All selected adapters independently probe the same HTTP canary over SOCKS. A failed path is removed immediately. Automatic mode selects the first healthy path. Manual mode requires the first path. Failback takes two successes and a stability window, normally 30 seconds. Recognized authentication or TLS errors quarantine the path until correction and restart. Missing approval, invalid database state or stale observations after 15 seconds block the managed path. Existing exit-level routing rules, including configured country fallback, still apply. New TCP, UDP and DNS traffic uses the selected adapter. A live session keeps its original endpoint. Verify UDP separately because the reachability probe is TCP.

Check `generated_at`, `nodes[].transit.active`, `reason` and `adapters[]`. Test loss, recovery and manual pinning in the lab. Confirm egress IP and subscription limits. To roll back, select the old approved profile or restore the old binding and static adapters, remove the environment setting and restart Edge in a maintenance window. Recheck both traffic directions.

The offline suite uses synthetic SQLite state, two loopback SOCKS5 test listeners, a local HTTP canary and a separate UDP echo socket. It does not require public network access or live credentials.

```sh
go test -count=1 -run '^TestTransit' ./cmd/ara-edge
```
