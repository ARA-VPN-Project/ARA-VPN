# Отдельная HTTPS-страница на Exit · Standalone Exit HTTPS page

## Настройка

На выходном узле можно разместить отдельную HTTPS-страницу. По умолчанию она выключена. Сначала выполните `ss -ltn` и выберите свободный TCP-порт на конкретном локальном IP. Учтите порты, зарезервированные под SSH, панель и транспорт между узлами. Если 443 уже занят, выберите другой порт или отдельный IP.

Служба сайта оставляет без изменений DNS, сетевые маршруты, правила межсетевого экрана и порты работающих служб.

Пример файла `/etc/ara-site/site.json`. Подставьте адрес, имя сайта и абсолютные пути к цепочке сертификатов и ключу.

```json
{
  "enabled": false,
  "listen": "192.0.2.10:8443",
  "server_name": "exit.example",
  "cert_file": "/etc/ara-site/fullchain.pem",
  "key_file": "/etc/ara-site/privkey.pem",
  "title": "Скоро вернёмся",
  "text": "Мы обновляем сайт. Пожалуйста, зайдите чуть позже.",
  "title_en": "We’ll be back soon",
  "text_en": "We’re updating this site. Please try again later."
}
```

Тексты необязательны. Заголовок допускает до 120 символов, текст до 2000. Разметка экранируется. Страница выбирает язык по браузеру, переключатели RU и EN задают `?lang=ru` и `?lang=en`. Предпросмотр создаёт новый локальный файл без ключей и сетевых подключений.

```sh
ara site preview --config /etc/ara-site/site.json --output preview-ru.html --lang ru
ara site preview --config /etc/ara-site/site.json --output preview-en.html --lang en
ara site check --config /etc/ara-site/site.json --json
```

Проверка сверяет пару ключа и сертификата, имя сервера и срок действия. Она не занимает порт. Для запуска установите `"enabled": true` и выберите ручной запуск `ara site serve --config /etc/ara-site/site.json` или отдельную службу ниже. Привязка занятого адреса завершается ошибкой. Проверяйте доступ из браузера с обычной проверкой TLS. Для закрытия сайта остановите службу и верните `"enabled": false`.

## Пример systemd · systemd example

Файл `/etc/systemd/system/ara-site.service`. Используйте отдельного системного пользователя `ara-site` без входа в систему. Дайте ему доступ для чтения только к данным сайта и отдельному ключу. Для примера на порту 8443 дополнительные права не нужны. Сверьте путь с `command -v ara`.

```ini
[Unit]
Description=Standalone HTTPS site
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ara-site
Group=ara-site
ExecStartPre=/usr/bin/ara site check --config /etc/ara-site/site.json
ExecStart=/usr/bin/ara site serve --config /etc/ara-site/site.json
Restart=no
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_INET6
CapabilityBoundingSet=
UMask=0077

[Install]
WantedBy=multi-user.target
```

```sh
systemctl daemon-reload
systemctl enable --now ara-site.service
systemctl status ara-site.service
curl --fail --head https://exit.example:8443/
```

Ожидается HTTP 200 на `/` и 404 на `/api/v1/status`. После замены ключа, обновления сертификата или изменения текста снова выполните `ara site check` и `systemctl restart ara-site.service`. Для отката используйте `systemctl disable --now ara-site.service`.

## English

The site is opt-in. Set a specific local IP and a dedicated free TCP port. Check `ss -ltn` and reserved SSH, management and transport ports first. A bind conflict stops startup. The site makes no DNS, firewall or routing changes. It exposes only GET and HEAD on the root path with the configured TLS SNI and Host. The document has no remote assets, cookies, analytics or management routes.

Use the JSON and commands above. Replace the example hostname, address and absolute TLS paths. Titles and messages are optional plain text, up to 120 and 2000 characters respectively. Preview writes a new file offline. Check validates the key pair, hostname and dates without binding. Set `enabled` to true to start. For systemd create a dedicated unprivileged `ara-site` account with read access to the site files and its own private key, verify the binary path, and use the unit above. It needs no capabilities on port 8443.

Verify HTTPS with normal certificate trust and check that management paths return 404. After certificate renewal or content changes, run the check again and restart only `ara-site.service`. To roll back, run `systemctl disable --now ara-site.service` and set `enabled` to false.
