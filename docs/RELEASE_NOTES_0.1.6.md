## ARA VPN 0.1.6

**Автоматический перезапуск служб и ускоренный запуск Edge**

В предыдущих версиях после установки пакетов служба могла продолжать работать со старой программой. Теперь ARA проверяет, какие процессы запущены, перезапускает затронутые службы и проверяет их порты. Это работает и при переходе с 0.1.5, в том числе для служб с собственными именами и экземпляров systemd. Выключенные службы остаются выключенными.

Edge восстанавливает расход подписок и устройств за один проход по журналу текущего месяца. На стенде Debian 13 ARM64 инициализация Edge с синтетическим журналом объёмом 583 МиБ заняла 2,41 с вместо 20,84 с. В замер не входят остановка предыдущего процесса, запуск транспорта и переподключение клиентов.

**Перед обновлением** сохраните базу, ключи, настройки и предыдущие пакеты. Соединения могут кратко прерваться. Начните с выхода, проверьте его и только потом обновляйте вход. Если на узле есть команда `ara`, используйте [версионный ZIP с обновляемой подписью](https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.6.zip). Для узлов без CLI выберите проверенные пакеты Debian под свою архитектуру.

[Обновление и восстановление](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.6/docs/RELEASE_0.1.6.md) · [Первая установка](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.6/docs/GETTING_STARTED.md) · [Домашний вход, VPS и мобильный трафик](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.6/docs/USE_CASES.md)

## English

**Verified service restarts and faster Edge startup**

A package upgrade could leave a running process on the previous executable. ARA now identifies affected services, restarts them and checks their listening ports. This includes upgrades from 0.1.5, custom unit names and systemd instances. Stopped services stay stopped.

Edge restores subscription and device usage in a single pass over the current month’s journal. Edge initialization with a synthetic 583 MiB journal took 2.41 seconds on Debian 13 ARM64, down from 20.84 seconds. The measurement excludes shutdown, transport startup and client reconnections.

**Before upgrading**, back up the database, keys, configuration and previous packages. Allow for a brief interruption. Upgrade the exit first, test it and then upgrade the entry. On nodes with the `ara` CLI, use the [versioned ZIP with a refreshed timestamp](https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.6.zip). For nodes without the CLI, verify and install the Debian packages for your architecture.

[Upgrade and recovery](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.6/docs/RELEASE_0.1.6.en.md) · [First installation](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.6/docs/GETTING_STARTED.en.md) · [Home servers, VPS and mobile data](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.6/docs/USE_CASES.en.md)

**Debian amd64 · arm64 · armhf (ARMv7)** — [Full changelog](https://github.com/ARA-VPN-Project/ARA-VPN/compare/v0.1.5...v0.1.6)
