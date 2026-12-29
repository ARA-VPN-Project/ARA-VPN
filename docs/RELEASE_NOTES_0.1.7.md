## ARA VPN 0.1.7

**Аварийные маршруты между узлами и восстановление Hysteria2**

Сервер отвечает на ping, но до него не доходит трафик. В такой ситуации можно потерять сразу несколько протоколов и доступ по SSH. В 0.1.7 для одной пары серверов можно заранее подготовить два дополнительных пути. Они ведут к тому же выходу, поэтому пользователи сохраняют адрес выхода и ссылки подписок.

В автоматическом режиме Edge сначала использует обычные каналы. Если все разрешённые каналы непрерывно сообщают об отказе 15 секунд, ARA выбирает готовый путь через WireGuard поверх IPIP или GRE. Время обнаружения и согласования пути добавляется к этим 15 секундам. После трёх минут стабильных ответов одного разрешённого порта служба пробует вернуться в обычную сеть. За доступностью каналов, маршрутом и задержкой каждого пути можно следить в **Обзоре**.

Для межсерверной Hysteria2 изменены настройки QUIC. Они устраняют воспроизведённое на стенде зависание HTTPS при переходе на маршрут с меньшим MTU. На существующей связи обновите файлы транспорта с обеих сторон. Включение аварийного резерва остаётся на усмотрение администратора. Оба узла и их сети должны поддерживать выбранные IP-протоколы. На случай отказа самого сервера потребуется второй выход.

**Как обновиться.** Сохраните базу, ключи, настройки и прежние пакеты. Проверьте запасной способ входа. Обновляйте по одному выходу, затем вход. Возможны краткие разрывы соединений. На узле с `ara` используйте [подписанный ZIP 0.1.7](https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.7.zip). На выходе только с `ara-engine` установите проверенный DEB своей архитектуры.

[Обновление и откат](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.7/docs/RELEASE_0.1.7.md) · [Настройка пары](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.7/docs/EMERGENCY_PATHS.md) · [Первая установка](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.7/docs/GETTING_STARTED.md)

## English

**Emergency routes between nodes and Hysteria2 recovery**

An exit can answer ping while application traffic and SSH time out. Version 0.1.7 lets you prepare two additional paths to the same exit. Users keep their subscription links and exit address.

In automatic mode, Edge uses ordinary transports first. If all eligible transports report continuous failure for 15 seconds, ARA selects a ready WireGuard path over IPIP or GRE. Detection and coordination take additional time. After three minutes of stable replies from the same eligible port, ARA tries the ordinary route again. **Overview** shows the active transport, route and individual round-trip times.

New inter-node Hysteria2 settings address a reproducible HTTPS stall after switching to a path with a smaller MTU. Regenerate the transport files on both ends of existing links. Emergency paths are optional. Both hosts and their networks must support the selected IP protocols. You still need a separate exit if the server itself fails.

**Upgrading.** Back up the database, keys, configuration and previous packages. Check an independent management route. Upgrade one exit at a time, then the entry. Connections may briefly drop. Use the [signed 0.1.7 ZIP](https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.7.zip) on nodes with the `ara` CLI. On an engine-only exit, verify and install the matching Debian package.

[Upgrade and recovery](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.7/docs/RELEASE_0.1.7.en.md) · [Pair setup](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.7/docs/EMERGENCY_PATHS.en.md) · [First installation](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.7/docs/GETTING_STARTED.en.md)

**Debian amd64 · arm64 · armhf (ARMv7)** · [Full changelog](https://github.com/ARA-VPN-Project/ARA-VPN/compare/v0.1.6...v0.1.7)
