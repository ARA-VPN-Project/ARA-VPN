# Что входит в ARA VPN 0.1.7

[English](#english) · [Файлы выпуска](https://github.com/ARA-VPN-Project/ARA-VPN/releases/tag/v0.1.7) · [Как проверить подпись](PUBLICATION.md)

Если вы проверяете конкретный сервер, начните с `dpkg --print-architecture`. Затем найдите имя установленного пакета в [реестре сборки](../licenses/INVENTORY.json). Для каждого исполняемого файла там есть путь, версия Go и SHA-256. По имени модуля можно узнать, в какие файлы он попал.

Для Debian amd64, arm64 и armhf (ARMv7) мы выпускаем один и тот же набор из четырёх пакетов. Выбирайте те, которые нужны [для роли сервера](INSTALL_ROLES.md).

| Пакет | Что он устанавливает |
| --- | --- |
| `ara` | Команду `ara` и службу `ara-agent` |
| `ara-control` | Панель управления и её помощник для обновлений |
| `ara-edge` | Входной узел и утилиту `ara-testpoint` для проверки связи |
| `ara-engine` | sing-box 1.14.9, службу `ara-backbone` для резервных путей и помощник для обновлений |

В 12 пакетах проверили 27 исполняемых файлов. На каждой архитектуре два пакета содержат один и тот же помощник для обновлений в разных каталогах. Поэтому у 27 файлов 24 уникальные контрольные суммы.

## Где найти исходники

В [выпуске 0.1.7](https://github.com/ARA-VPN-Project/ARA-VPN/releases/tag/v0.1.7) есть два архива. В `ARA-VPN-0.1.7-source.tar.gz` лежат исходники ARA, инструкции и сценарии сборки. В `THIRD-PARTY-SOURCES.tar.gz` входят исходники 102 модулей, Go 1.27.5 и копия реестра.

Для проверки одного модуля откройте его запись в `modules`. Поле `source_archive` указывает путь внутри второго архива, `source_zip_sha256` содержит контрольную сумму ZIP, а `binaries` перечисляет файлы, которые используют этот модуль.

[Сборка из исходников](../SOURCES.md) · [Лицензии](LICENSE_REVIEW.md) · [Реестр версии 0.1.1](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.1/docs/SBOM.md)

## English

To check a running server, run `dpkg --print-architecture` and look up its package in the [build inventory](../licenses/INVENTORY.json). Each executable has an installation path, a Go version and a SHA-256 digest. The `binaries` field for each module tells you which files include it.

ARA VPN 0.1.7 ships four packages for each of Debian amd64, arm64 and armhf (ARMv7). Choose the set for [your server’s role](INSTALL_ROLES.md#english). Across the 12 packages we checked 27 executable files. On each architecture, the control and engine packages install identical copies of the update helper in different directories. This accounts for the 24 distinct digests.

The [release](https://github.com/ARA-VPN-Project/ARA-VPN/releases/tag/v0.1.7) includes two source archives. `ARA-VPN-0.1.7-source.tar.gz` contains the project and its build scripts. `THIRD-PARTY-SOURCES.tar.gz` contains the sources for 102 modules, Go 1.27.5 and a copy of the inventory. Find a module by its `source_archive` path, then compare the ZIP digest with `source_zip_sha256`.

[Verify the release](PUBLICATION.md#english) · [Build from source](../SOURCES.md) · [Licenses](LICENSE_REVIEW.md#english)
