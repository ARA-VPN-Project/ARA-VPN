# Какую роль выбрать при установке ARA 0.1.6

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

Из проверенной копии исходников 0.1.6 выполните одну из команд. Первая открывает меню, вторая сразу показывает состав роли. Интернет и права администратора не нужны.

```sh
sh release/install.sh --dry-run
sh release/install.sh --dry-run exit-site
```

В терминале введите номер роли. Enter или `0` отменяет выбор. Без терминала укажите роль явно. Корневой `install.sh` ставит закреплённый в нём выпуск. Без аргументов он выбирает `server` и запускает мастер панели. Для меню используйте `release/install.sh` по инструкции ниже.

## Новая установка на Debian

Сначала проверьте сам установщик по независимому доверенному источнику. Значения `BASE` и `MANIFEST_SHA256` берите из проверенных материалов конкретного выпуска для своей архитектуры. Первое обозначает HTTPS-каталог с пакетами, второе — контрольную сумму файла `SHA256SUMS-<архитектура>`. Перед установкой сохраните текущие настройки. Если ARA уже работает, следуйте [инструкции обновления до 0.1.6](RELEASE_0.1.6.md).

Проверка загружает пакеты, сверяет хеши и запускает имитацию установки. Без режима действует `--check`. Для проверки конкретной роли можно заменить `menu` на её имя.

```sh
sh release/install.sh "$BASE" 0.1.6 "$MANIFEST_SHA256" menu --check
```

На первом сервере запустите мастер панели. Параметр `--setup-panel` добавляет команду `ara` и нужный ей движок к комплекту `server` или `control`. Обычный `--apply` только устанавливает пакеты.

```sh
sudo sh release/install.sh "$BASE" 0.1.6 "$MANIFEST_SHA256" server --setup-panel
```

На второй машине выберите одну роль. Вариант `menu --apply` попросит отдельно подтвердить установку. Для сценария без диалога передавайте `exit --apply` или `exit-site --apply`.

```sh
sudo sh release/install.sh "$BASE" 0.1.6 "$MANIFEST_SHA256" menu --apply
```

## Службы при обновлении

Для постоянных адаптеров используйте отдельные службы systemd с именами вида `ara-transit@eu.service` и прямым запуском `/usr/lib/ara/sing-box`. При замене программы установщик 0.1.6 перезапустит работающие службы по очереди. Если используется собственная обёртка или имя за пределами `ara-*.service`, проверьте перезапуск вручную. Для `exit` с одним `ara-engine` скачайте [проверенный пакет своей архитектуры](PUBLICATION.md). В этой роли команды `ara` нет.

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

3. Полученные файлы содержат данные доступа. Передайте по защищённому каналу `exitin-<ID>.json` только на выход, а `exitch-<ID>.json` только на вход. Для проверки в отдельном терминале на каждом узле используйте следующие команды. В примере `ara-exit` — заранее созданный системный пользователь без входа в оболочку. На чистом Debian его можно создать командой `sudo adduser --system --group --no-create-home ara-exit`. Дайте пользователям служб доступ на чтение только необходимых им файлов. Сохраните конфигурации под именами из примера.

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

## English

Choose **server** for the main machine with a panel and client ingress. Choose **exit** for an additional egress machine or **exit-site** for egress with the optional static HTTPS site tools. **control** is management only, **ingress** and **edge** are access only, and **client** connects a Debian machine to a VPN.

Use the 0.1.6 release installer shown above. The top-level launcher installs its pinned release and defaults to the server role. Use `--dry-run` for an offline preview, `--check` for verified downloads and package simulation, `--apply` for package installation and `--setup-panel` for first-time panel setup with the CLI and engine. In a terminal, omit the role or specify `menu`. Press Enter to cancel. Automated jobs must supply a role. Obtain the installer, HTTPS release base and architecture manifest hash from a trusted release. For an [existing installation](GETTING_STARTED.en.md#upgrade-an-existing-node), use the signed update channel or verified Debian packages. An engine-only exit has no `ara` command. Run persistent adapters directly under systemd using names such as `ara-transit@eu.service` so the installer can restart them during an upgrade.

In Network, register a foreign node, create a TLS transport profile and link it to your Edge. Set `LINK_ID` and render the pair using the command above with your own reachable IP and certificate paths. Securely transfer the inbound file to Exit and the adapter to Edge. Run the checks and temporary foreground commands shown above under dedicated service accounts. Set up persistent services separately. Restrict the exit port to Edge and keep the adapter on loopback. Configure Edge TLS, grants, the per-exit resolver and HTTP canary. Verify actual egress IP and UDP separately. Roll back by stopping the candidate processes and restoring the previous binding and configurations. See [transports](TRANSIT_NEXT.md), [failover](FAILOVER_NEXT.md) and [optional site](EXIT_SITE.md).
