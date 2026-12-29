# Какую роль выбрать при установке ARA 0.1.7

[English](#english) · [Первый запуск](GETTING_STARTED.md)

Если ставите ARA с нуля на двух серверах, на первом выберите **1. Главный сервер**. Сюда подключаются люди, здесь вы управляете подписками. На втором выберите **2. Зарубежный выход**. Сайты видят его IP, когда правила направляют трафик через этот выход. Если там нужен ещё и обычный сайт, выберите **6** вместо **2**.

| № | Роль | Когда подходит | Пакеты с `--apply` |
|---|---|---|---|
| 1 | `server` | Главный сервер с панелью и входом | `ara-engine ara-edge ara-control` |
| 2 | `exit` | Дополнительный выход без панели | `ara-engine` |
| 3 | `control` | Отдельная панель управления | `ara-control` |
| 4 | `client` | Компьютер с Debian, который подключается к VPN | `ara-engine ara` |
| 5 | `ingress` или `edge` | Вход для клиентов, панель уже есть на другой машине | `ara-engine ara ara-edge` |
| 6 | `exit-site` | Выход и возможность разместить HTTPS-сайт | `ara-engine ara` |

## Посмотреть меню без установки

Из проверенной копии исходников 0.1.7 выполните одну из команд. Первая открывает меню, вторая сразу показывает состав роли. Интернет и права администратора не нужны.

```sh
sh release/install.sh --dry-run
sh release/install.sh --dry-run exit-site
```

В терминале введите номер роли. Enter или `0` отменяет выбор. Без терминала укажите роль явно. Корневой `install.sh` ставит закреплённый в нём выпуск. Без аргументов он выбирает `server` и запускает мастер панели. Для меню используйте `release/install.sh` по инструкции ниже.

## Новая установка на Debian

Сначала проверьте сам установщик по независимому доверенному источнику. Значения `BASE` и `MANIFEST_SHA256` берите из проверенных материалов конкретного выпуска для своей архитектуры. В `BASE` укажите адрес HTTPS-каталога с пакетами, в `MANIFEST_SHA256` запишите контрольную сумму файла `SHA256SUMS-<архитектура>`. Перед установкой сохраните текущие настройки. Если ARA уже работает, следуйте [инструкции обновления до 0.1.7](RELEASE_0.1.7.md).

Проверка загружает пакеты, сверяет хеши и запускает имитацию установки. Без режима действует `--check`. Для проверки конкретной роли можно заменить `menu` на её имя.

```sh
sh release/install.sh "$BASE" 0.1.7 "$MANIFEST_SHA256" menu --check
```

На первом сервере запустите мастер панели. Параметр `--setup-panel` добавляет команду `ara` и нужный ей движок к комплекту `server` или `control`. Обычный `--apply` только устанавливает пакеты.

```sh
sudo sh release/install.sh "$BASE" 0.1.7 "$MANIFEST_SHA256" server --setup-panel
```

На второй машине выберите одну роль. Вариант `menu --apply` попросит отдельно подтвердить установку. Для сценария без диалога передавайте `exit --apply` или `exit-site --apply`.

```sh
sudo sh release/install.sh "$BASE" 0.1.7 "$MANIFEST_SHA256" menu --apply
```

## Службы при обновлении

Для постоянных адаптеров используйте отдельные службы systemd с именами вида `ara-transit@eu.service` и прямым запуском `/usr/lib/ara/sing-box`. При замене программы установщик 0.1.7 перезапустит работающие службы по очереди. Если используется собственная обёртка или имя за пределами `ara-*.service`, проверьте перезапуск вручную. Для `exit` с одним `ara-engine` скачайте [проверенный пакет своей архитектуры](PUBLICATION.md). В этой роли команды `ara` нет.

## Связать серверы

Установка пакетов оставляет соединение выключенным. Панель, выход и сайт запускаются отдельно. Дальше показан пример одного канала VLESS с TLS. Используйте адрес, который назначен сетевому интерфейсу выхода и доступен со входа. Укажите своё доменное имя из сертификата вместо `exit.example` и свой адрес вместо `192.0.2.10`.

1. На главном сервере в разделе «Сеть» выберите существующий вход, добавьте выход типа `foreign` с нужной страной, создайте профиль транспорта VLESS с TLS и свяжите вход с выходом. Запишите ID связи в переменную `LINK_ID`. На выходе подготовьте сертификат, закрытый ключ и их обновление.
2. На главном сервере подготовьте файлы связи в новом закрытом каталоге. Укажите фактические пути к сертификату и ключу на зарубежной машине. На главный сервер переносить сам закрытый ключ не требуется.

```sh
sudo -u ara-control ara --state-dir /var/lib/ara-control node transport render \
  --link "$LINK_ID" --endpoint 192.0.2.10:30443 --socks-port 31172 \
  --server-cert /etc/ara-exit/fullchain.pem --server-key /etc/ara-exit/privkey.pem \
  --out /var/lib/ara-control/stage-exit --json
```

3. Полученные файлы содержат данные доступа. Передайте по защищённому каналу `exitin-<ID>.json` только на выход, а `exitch-<ID>.json` только на вход. Для проверки в отдельном терминале на каждом узле используйте следующие команды. В примере служба работает от имени системного пользователя `ara-exit` без входа в оболочку. На чистом Debian его можно создать командой `sudo adduser --system --group --no-create-home ara-exit`. Дайте пользователям служб доступ на чтение только необходимых им файлов. Сохраните конфигурации под именами из примера.

**На выходе**

```sh
sudo -u ara-exit /usr/lib/ara/sing-box check -c /etc/ara-exit/exit.json
sudo -u ara-exit /usr/lib/ara/sing-box run -c /etc/ara-exit/exit.json
```

**На входе**

```sh
sudo -u ara-edge /usr/lib/ara/sing-box check -c /etc/ara-edge/adapter.json
sudo -u ara-edge /usr/lib/ara/sing-box run -c /etc/ara-edge/adapter.json
```

4. `run` работает в текущем терминале до остановки. Для постоянной работы настройте отдельные службы systemd для этих двух процессов. В примере TCP 30443 на выходе нужен для входного сервера. Локальный SOCKS-порт 31172 не публикуйте. В `/etc/ara-edge/edge.json` задайте для этого выхода `socks_addr` равным `127.0.0.1:31172`, доступный через выход DNS и адрес контрольного HTTP-сервиса `probe_addr` с ответом на `/canary.txt` и маркером `CANARY`. Также нужны конфигурация клиентского входа, TLS и права подписки. Проверьте подключение, фактический IP, UDP, DNS и доступ к управлению. При неудаче остановите тестовые процессы, восстановите предыдущую привязку и конфигурацию.
5. Если выбрали `exit-site`, настройте [сайт](EXIT_SITE.md) на отдельном свободном порту. Сначала проверьте его командой `ara site check --config /etc/ara-site/site.json`. Для нескольких транспортов одного выхода см. [переключение](FAILOVER_NEXT.md).

### Резерв между узлами

Для новой пары можно выбрать [аварийный резерв](EMERGENCY_PATHS.md) при создании связи. Для действующей пары откройте **Сеть → Аварийный резерв → Настроить**. На обоих узлах нужна версия 0.1.7. Установка пакета сама по себе не создаёт интерфейсов. Подготовьте независимый доступ к обеим консолям и проверьте каждый путь до включения автоматического режима.

## English

On a fresh machine, use the [main installer](GETTING_STARTED.en.md). With no arguments, the top-level `install.sh` selects `server` and starts the panel wizard. Its optional second argument is `--check`. The menu and the other flags below belong to `release/install.sh` in the source tree.

| Role | Use it for | Packages with `--apply` |
| --- | --- | --- |
| `server` | Panel and entry on one host | `ara-engine ara-edge ara-control` |
| `exit` | A second server that connects to the destination site | `ara-engine` |
| `control` | Panel only | `ara-control` |
| `client` | A Debian device connecting to the VPN | `ara-engine ara` |
| `ingress` or `edge` | Client entry managed by a separate panel | `ara-engine ara ara-edge` |
| `exit-site` | Exit with tools for a separate HTTPS site | `ara-engine ara` |

### Preview the packages

Run this from a verified 0.1.7 source checkout. The preview works offline without administrator privileges. Replace `exit-site` with another role or omit it in a terminal to see the menu.

```sh
sh release/install.sh --dry-run exit-site
```

For a download check, set `BASE` to the trusted HTTPS package directory and `MANIFEST_SHA256` to the verified digest of the architecture-specific manifest. With the release installer, `--check` simulates package installation. Use `--apply` to install packages or `--setup-panel` to add the CLI and engine and run the first panel setup for `server` or `control`. Specify the role explicitly in automation.

```sh
sh release/install.sh "$BASE" 0.1.7 "$MANIFEST_SHA256" exit --check
```

### Link the servers

1. Under **Network**, register the foreign exit, create a TLS transport profile and link it to Edge. Follow the [transport guide](TRANSIT_NEXT.md#english) and the [command examples](#связать-серверы) with your own link ID, reachable address and certificate paths.
2. Transfer the inbound file `exitin-<ID>.json` to the exit and the adapter `exitch-<ID>.json` to Edge over a secure channel. Each file contains credentials. Grant read access only to the service that needs it.
3. Check each file under its service account. Foreground tests end when you stop the process. For ongoing use, run each adapter directly under systemd with a name such as `ara-transit@eu.service`. Restrict access to the exit port to Edge and keep the Edge SOCKS port on loopback.
4. Configure Edge TLS, access grants, the per-exit resolver and the HTTP probe. Check the client’s exit IP, DNS, UDP and panel access. If the test fails, stop the test processes and restore the previous binding and configurations.

For [upgrades](RELEASE_0.1.7.en.md), an engine-only exit needs a verified Debian package because it has no `ara` command. See also [failover](FAILOVER_NEXT.md#english) and the [optional exit site](EXIT_SITE.md#english).

### Optional network failover

Choose [emergency paths](EMERGENCY_PATHS.en.md) when creating a link or open **Network → Emergency paths → Configure** on an existing pair. Upgrade both ends to 0.1.7 first. Installation leaves the feature off. Arrange independent console access to each host and test each path before enabling automatic mode.
