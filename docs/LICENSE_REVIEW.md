# Лицензии ARA VPN 0.1.7

[English](#english) · [Состав пакетов](SBOM.md) · [Исходники выпуска](../SOURCES.md)

Код и документация ARA VPN выпускаются под [AGPL-3.0-or-later](../LICENSE). В [NOTICE](../NOTICE) указано, на какие материалы распространяется лицензия проекта. Условия использования названия и логотипа собраны в [правилах бренда](../TRADEMARKS.md).

В пакет `ara-engine` входит sing-box 1.14.9 под GPL-3.0-or-later. Мы прилагаем [уведомление авторов sing-box](../licenses/SING-BOX-LICENSE) и [полный текст GPL](../licenses/GPL-3.0.txt). В этом выпуске движок собран из исходников Go с отключённым CGO.

Если вам нужно проверить зависимость, найдите её в [реестре сборки](../licenses/INVENTORY.json). Поле `notice_files` укажет на файлы с условиями и уведомлениями авторов именно той версии, которая вошла в сборку. Они хранятся в [каталоге сторонних компонентов](../licenses/third-party). Лицензии системных пакетов, установленных отдельно через Debian, можно найти на сервере в `/usr/share/doc/`.

Вместе с [пакетами 0.1.7](https://github.com/ARA-VPN-Project/ARA-VPN/releases/tag/v0.1.7) опубликованы исходники проекта и зависимостей. [Порядок проверки](PUBLICATION.md) одинаков для всех трёх архитектур.

## English

The project’s [AGPL-3.0-or-later license](../LICENSE) covers ARA VPN code and documentation. See [NOTICE](../NOTICE) for scope and [TRADEMARKS.md](../TRADEMARKS.md) for the name and logo.

The `ara-engine` package includes sing-box 1.14.9 under GPL-3.0-or-later. We ship its [upstream notice](../licenses/SING-BOX-LICENSE) and the [full GPL text](../licenses/GPL-3.0.txt). This release builds the engine from Go sources with CGO disabled.

To check a dependency, find its version in the [build inventory](../licenses/INVENTORY.json) and follow its `notice_files` entries. The [release downloads](https://github.com/ARA-VPN-Project/ARA-VPN/releases/tag/v0.1.7) include the corresponding source archives. For system packages installed separately by Debian, check `/usr/share/doc/` on the server.

[Verify the release](PUBLICATION.md#english) · [Build inventory](SBOM.md#english) · [Historical review for 0.1.1](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.1/docs/LICENSE_REVIEW.md)
