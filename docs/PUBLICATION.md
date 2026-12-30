# ARA VPN 0.1.7 · Проверка выпуска

[English](#english) · [Файлы выпуска](https://github.com/ARA-VPN-Project/ARA-VPN/releases/tag/v0.1.7)

Начните с команды `dpkg --print-architecture`. Она покажет, какие пакеты подойдут для вашего сервера. Выпуск [ARA VPN 0.1.7](https://github.com/ARA-VPN-Project/ARA-VPN/releases/tag/v0.1.7) доступен для Debian amd64, arm64 и armhf (ARMv7). [Состав пакетов](SBOM.md) и [лицензии компонентов](LICENSE_REVIEW.md) можно проверить до установки.

## Проверка до запуска

Скачайте файлы выпуска в один каталог. Проверьте отпечаток ключа подписи через независимый доверенный канал. Файл `allowed_signers` содержит только открытый ключ. Одного совпадения контрольной суммы со скачанным рядом файлом недостаточно.

```sh
awk '{print $2, $3}' allowed_signers | ssh-keygen -lf -
```

Для ключа этого выпуска ожидается отпечаток `SHA256:2O3QHuDlQYVhwud7+m52293UFmAS+cOOSuBq++AwyT0`. После сверки проверьте подпись списка и сами файлы.

```sh
ssh-keygen -Y verify -f allowed_signers -I ara-vpn-release -n ara-vpn-release \
  -s RELEASE-SHA256SUMS.sig < RELEASE-SHA256SUMS &&
sha256sum -c RELEASE-SHA256SUMS
```

Если файл отсутствует или проверка завершилась ошибкой, остановитесь. При выборочном скачивании после проверки подписи сверяйте каждую нужную строку списка отдельно.

**Откуда вы скачали ZIP?** Список `RELEASE-SHA256SUMS` относится только к файлам из GitHub Releases. На [странице загрузки](https://ara-vpn-project.github.io/ARA-VPN/) архив собран отдельно и регулярно получает новую подписанную метку времени. Даже с теми же пакетами его контрольная сумма может отличаться. Такой архив проверяйте через [`ara update check`](UPDATE_CHANNEL.md).

## Установка и обновление

Для новой установки выберите архив под свою архитектуру. Например, для ARM64 распакуйте `ARA-VPN-0.1.7-debian-arm64.tar.gz`. Команда `sh setup.sh server --check` проверяет пакеты и показывает план. [Выберите роль](INSTALL_ROLES.md) до установки.

На действующих узлах сохраните резервную копию базы, конфигураций, ключей и предыдущих пакетов. Проверьте доступ к консоли. Сначала обновите один выход и убедитесь, что передача данных работает. Затем обновите панель и вход. При замене программы установщик перезапускает использующие её активные службы `ara-*.service`. Учитывайте возможный перерыв связи и [особенности собственных служб](RELEASE_0.1.7.md). Проверьте прежнюю подписку, лимиты и фактический маршрут. При сбое остановите развёртывание и восстановите согласованный набор пакетов и данных.

Для обновления по HTTPS используйте [канал с актуальными метаданными](UPDATE_CHANNEL.md). Клиент выбирает из 12 пакетов установленные компоненты для своей архитектуры. Для выхода с одним `ara-engine` используйте проверенный пакет Debian этой архитектуры. При первом подключении сверьте открытый корневой ключ `update-root.keys` с доверенной копией. Сохраняйте установленный корень доверия при последующих обновлениях.

## Подготовка к публикации

- Сверьте номер выпуска в `VERSION`, установщике, профиле организации, обоих README, руководствах, `third_party.lock.json` и [реестре сборки](../licenses/INVENTORY.json). Убедитесь, что для всех трёх архитектур указаны правильные контрольные суммы. Проверьте родительский коммит и подпись тега.
- Соберите исходники из проверенного списка файлов. Исключите локальное состояние, журналы, резервные копии и ключи доступа. Выполните `python3 release/check-licenses.py --dist dist/v0.1.7`. Вместе с пакетами опубликуйте `ARA-VPN-0.1.7-source.tar.gz`, `THIRD-PARTY-SOURCES.tar.gz`, установщики, контрольные суммы и подпись.
- Сохраните подписанные файлы выпуска без изменений. Для канала подготовьте три документа TUF по [инструкции издателя](UPDATE_CHANNEL.md). Проверьте отказ при повреждении пакета, постороннем ключе, просроченной подписи и откате.
- Без входа в GitHub откройте [профиль автора](https://github.com/viacheslav-fomenko#choose-a-project), [страницу организации](https://github.com/ARA-VPN-Project), [репозиторий](https://github.com/ARA-VPN-Project/ARA-VPN) и [страницу загрузки](https://ara-vpn-project.github.io/ARA-VPN/). Проверьте номер версии и ссылки в обоих языковых разделах. Убедитесь, что [последний выпуск](https://github.com/ARA-VPN-Project/ARA-VPN/releases/latest) открывает нужный тег. Скачайте пакеты и проверьте установку на чистой Debian amd64.

## Повторная проверка трёх сборок

Для проверки всех сборок на одном стенде используйте изолированный сервер Debian amd64 или arm64 с Python 3, OpenSSL, dpkg и доступом к интерфейсу loopback. Установите QEMU user-mode для двух остальных архитектур. На amd64 понадобятся `qemu-arm` и `qemu-aarch64`, на arm64 нужны `qemu-arm` и `qemu-x86_64`. После проверки подписи запустите тест от обычного пользователя из каталога исходников соответствующей версии.

```sh
python3 tests/transport/release_arch.py dist/v0.1.7
```

Сценарий извлекает пакеты во временный каталог, сверяет версию, архитектуру и хеши, запускает каждую программу и проверяет передачу данных и учёт трафика. Для ARM используется QEMU. Установка в систему и внешние серверы не требуются. Полный сценарий `ingress_next.py` дополнительно проверяет клиент Xray отдельно от пакетного теста.

## English

Download `allowed_signers`, `RELEASE-SHA256SUMS`, `RELEASE-SHA256SUMS.sig` and the files you need from [release 0.1.7](https://github.com/ARA-VPN-Project/ARA-VPN/releases/tag/v0.1.7) into the same directory. Check the signing key fingerprint against an independently trusted copy before relying on the signature.

```sh
awk '{print $2, $3}' allowed_signers | ssh-keygen -lf -
```

The expected fingerprint is `SHA256:2O3QHuDlQYVhwud7+m52293UFmAS+cOOSuBq++AwyT0`. Stop if it differs. Verify the signature on the file list.

```sh
ssh-keygen -Y verify -f allowed_signers -I ara-vpn-release -n ara-vpn-release \
  -s RELEASE-SHA256SUMS.sig < RELEASE-SHA256SUMS
```

Continue only after a successful signature check. If you have the full set, run `sha256sum -c RELEASE-SHA256SUMS`. For a single archive, verify its exact entry. This example uses ARM64.

```sh
grep -F '  ARA-VPN-0.1.7-debian-arm64.tar.gz' RELEASE-SHA256SUMS | sha256sum -c -
```

Check for the exact filename followed by `OK`. Stop on missing files or errors. Repeat for every file you plan to use. For a fresh install, unpack the verified archive and use `sh setup.sh server --check` to preview the [selected role](INSTALL_ROLES.md#english).

**Where did you download the ZIP?** `RELEASE-SHA256SUMS` covers the files on GitHub Releases. The [download page](https://ara-vpn-project.github.io/ARA-VPN/#en) builds its ZIP separately and refreshes the signed timestamp. Its checksum can differ even when the Debian packages are identical. Use [`ara update check`](UPDATE_CHANNEL.md#english) to verify that ZIP.

For an [existing server](RELEASE_0.1.7.en.md), keep a consistent backup and the previous packages. Test one exit at a time and update Edge last. When using the [signed update channel](UPDATE_CHANNEL.md#english), check the initial `update-root.keys` against a trusted copy and keep the installed trust root for subsequent updates.

### Preparing and testing a release

1. Check the parent commit and tag signature. Compare `VERSION` with the installer, the organization profile, both READMEs, the guides, `third_party.lock.json` and the [binary inventory](SBOM.md#english). Verify the engine hashes for all three architectures.
2. Export only reviewed files. Exclude local state, credentials, logs and backups. Run `python3 release/check-licenses.py --dist dist/v0.1.7`. Publish the project and third-party sources alongside installers, checksums and the signature.
3. Keep the signed files intact. Test rejection of corrupt packages, untrusted keys, expired metadata and older versions.
4. While signed out, open the [author’s profile](https://github.com/viacheslav-fomenko#choose-a-project), the [organization](https://github.com/ARA-VPN-Project), the [project](https://github.com/ARA-VPN-Project/ARA-VPN) and the [download page](https://ara-vpn-project.github.io/ARA-VPN/#en). Check the version and links in both languages. Make sure [the latest release](https://github.com/ARA-VPN-Project/ARA-VPN/releases/latest) points to the intended tag. Download the files and test installation on a fresh Debian amd64 system.

On an isolated Debian amd64 or arm64 host, install Python 3, OpenSSL, dpkg and QEMU user-mode for the other two architectures. On amd64 you’ll need `qemu-arm` and `qemu-aarch64`. On arm64 use `qemu-arm` and `qemu-x86_64`. Make sure loopback is available.

Run `python3 tests/transport/release_arch.py dist/v0.1.7` as a regular user from the matching source tree. It extracts packages to a temporary directory, checks versions, architectures and hashes, and tests transfers and usage accounting. The separate `ingress_next.py` test also exercises the Xray client.
