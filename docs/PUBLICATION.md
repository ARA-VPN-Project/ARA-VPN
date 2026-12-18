# ARA VPN 0.1.6 · Проверка выпуска

[English](#english) · [Файлы выпуска](https://github.com/ARA-VPN-Project/ARA-VPN/releases/tag/v0.1.6)

[ARA VPN 0.1.6](https://github.com/ARA-VPN-Project/ARA-VPN) обновляет пакеты `ara`, `ara-control`, `ara-edge` и `ara-engine`. Версия одинакова для Debian amd64, arm64 и armhf (ARMv7). Определите архитектуру системы командой `dpkg --print-architecture`.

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

## Установка и обновление

Для новой установки выберите архив под свою архитектуру. Например, для ARM64 распакуйте `ARA-VPN-0.1.6-debian-arm64.tar.gz`. Команда `sh setup.sh server --check` проверяет пакеты и показывает план. [Выберите роль](INSTALL_ROLES.md) до установки.

На действующих узлах сохраните резервную копию базы, конфигураций, ключей и предыдущих пакетов. Проверьте доступ к консоли. Сначала обновите один выход и убедитесь, что передача данных работает. Затем обновите панель и вход. При замене программы установщик перезапускает использующие её активные службы `ara-*.service`. Учитывайте возможный перерыв связи и [особенности собственных служб](RELEASE_0.1.6.md). Проверьте прежнюю подписку, лимиты и фактический маршрут. При сбое остановите развёртывание и восстановите согласованный набор пакетов и данных.

Для обновления по HTTPS используйте [канал с актуальными метаданными](UPDATE_CHANNEL.md). Клиент выбирает из 12 пакетов установленные компоненты для своей архитектуры. Для выхода с одним `ara-engine` используйте проверенный пакет Debian этой архитектуры. При первом подключении сверьте открытый корневой ключ `update-root.keys` с доверенной копией. Сохраняйте установленный корень доверия при последующих обновлениях.

## Подготовка к публикации

- Проверьте родительский коммит и подпись тега. Соберите публичное дерево из проверенного перечня исходников. Исключите локальное состояние, журналы, резервные копии и ключи доступа.
- Проверьте `python3 release/check-licenses.py --dist dist/v0.1.6`. Вместе с пакетами предоставьте `ARA-VPN-0.1.6-source.tar.gz`, `THIRD-PARTY-SOURCES.tar.gz`, установщики, контрольные суммы и подпись.
- Сохраните подписанные файлы выпуска без изменений. Для канала подготовьте три документа TUF по [инструкции издателя](UPDATE_CHANNEL.md). Проверьте отказ при повреждении пакета, постороннем ключе, просроченной подписи и откате.
- После публикации проверьте анонимную загрузку и установку на чистой Debian amd64.

## Повторная проверка трёх сборок

На изолированной Debian amd64 установите QEMU user-mode с командами `qemu-arm` и `qemu-aarch64`. Нужны также Python 3, OpenSSL, dpkg и доступ к локальному сетевому интерфейсу. После проверки подписи запустите от обычного пользователя из каталога исходников соответствующей версии.

```sh
python3 tests/transport/release_arch.py dist/v0.1.6
```

Сценарий извлекает пакеты во временный каталог, сверяет версию, архитектуру и хеши, запускает каждую программу и проверяет передачу данных и учёт трафика. Для ARM используется QEMU. Установка в систему и внешние серверы не требуются. Полный сценарий `ingress_next.py` дополнительно проверяет клиент Xray отдельно от пакетного теста.

## English

Download `allowed_signers`, `RELEASE-SHA256SUMS`, `RELEASE-SHA256SUMS.sig` and the files you need from [release 0.1.6](https://github.com/ARA-VPN-Project/ARA-VPN/releases/tag/v0.1.6) into the same directory. Check the signing key fingerprint against an independently trusted copy before relying on the signature.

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
grep -F '  ARA-VPN-0.1.6-debian-arm64.tar.gz' RELEASE-SHA256SUMS | sha256sum -c -
```

Check for the exact filename followed by `OK`. Stop on missing files or errors. Repeat for every file you plan to use. For a fresh install, unpack the verified archive and use `sh setup.sh server --check` to preview the [selected role](INSTALL_ROLES.md#english).

For an [existing server](RELEASE_0.1.6.en.md), keep a consistent backup and the previous packages. Test one exit at a time and update Edge last. When using the [signed update channel](UPDATE_CHANNEL.md#english), check the initial `update-root.keys` against a trusted copy and keep the installed trust root for subsequent updates.

### Preparing and testing a release

Check the parent commit and tag signature. Include only reviewed sources. Exclude local state, credentials, logs and backups. Run `python3 release/check-licenses.py --dist dist/v0.1.6`. Include the source archive, third-party sources, installers, checksums and signature. Keep the signed files intact. Test rejection of corrupt packages, untrusted keys, expired metadata and older versions. Verify anonymous download and installation on a fresh Debian amd64 system after publication.

For the three architecture checks use an isolated Debian amd64 host with Python 3, OpenSSL, dpkg, loopback and QEMU user-mode tools `qemu-arm` and `qemu-aarch64`. Run `python3 tests/transport/release_arch.py dist/v0.1.6` as a regular user from the matching source tree. It extracts packages to a temporary directory, checks versions, architectures and hashes, and tests transfers and usage accounting. The separate `ingress_next.py` test also exercises the Xray client.
