# Связь между панелями по IPv6 / IPv6-only panel federation

## Русский

По умолчанию сохраняется обычный выбор IPv4 или IPv6. Настройка
`ARA_FEDERATION_IPV6_ONLY=1` действует на **исходящие** запросы федерации
одного процесса. Чтобы обе панели общались только по IPv6, включите её
на обеих сторонах. Переменная относится сразу ко всем соседним панелям.

1. Проверьте маршрут IPv6 и доступ к HTTPS другой панели. Для DNS-имени,
   например `https://panel.example:29445`, нужна запись AAAA и доверенный
   сертификат на это имя. При прямом адресе `https://[2001:db8::40]:29445`
   укажите IPv6 в квадратных скобках. Сертификат должен содержать этот
   IP-адрес в SAN. Это примеры, замените хост и порт на свои.
2. Убедитесь, что запросы доходят до HTTPS панели по IPv6. Параметр
   оставляет входящие адреса без изменений. Если панель слушает только
   локальный адрес, можно использовать имеющийся HTTPS-прокси перед ней.
   Ограничьте входящий доступ адресами доверенных панелей и администраторов.
3. Для пакетной установки с systemd откройте `sudo systemctl edit ara-control.service`
   и добавьте следующий фрагмент.

```ini
[Service]
Environment=ARA_FEDERATION_IPV6_ONLY=1
```

4. В согласованное окно выполните `sudo systemctl restart ara-control.service`.
   Если связываете панели или запрашиваете конфигурацию Edge через `ara`,
   задайте `ARA_FEDERATION_IPV6_ONLY=1` и для соответствующей команды.
   Служба и оболочка получают переменные окружения раздельно.
5. Проверьте запрос событий на связанной панели, где уже выдано разрешение
   на чтение. В адресе для обмена событиями укажите только HTTPS, хост
   и при необходимости порт. Обычная проверка TLS и подписей продолжает
   действовать. При недоступности IPv6 запрос завершится ошибкой.

Клиент использует `tcp6`, сохраняет DNS-имя для TLS и игнорирует
`HTTP_PROXY` и `HTTPS_PROXY`. При наличии только A-записи перехода на IPv4
нет. Литеральный IPv4 и IPv4-mapped IPv6 отклоняются. Разрешение имён
по-прежнему выполняет ОС. Транспорт DNS, трафик VPN, отправка квот Edge и
отчёты `ara report` настраиваются отдельно. Откат — удалите добавленную
строку из настройки службы, перезапустите её и уберите переменную из CLI.

## English

The default keeps standard dual-stack dialing. Set
`ARA_FEDERATION_IPV6_ONLY=1` for **outgoing** federation calls to all peers
in the calling process. Set it on both control services for both directions.
For a packaged systemd service use `sudo systemctl edit ara-control.service`
with the snippet above and restart the service during maintenance.
Set the variable separately for CLI calls such as pairing and signed Edge
configuration sync. To revert, remove that environment setting and restart.

Use a reachable HTTPS endpoint with an AAAA record and a trusted certificate
matching its name, or a bracketed IPv6 address with a matching IP SAN.
The setting preserves TLS verification, SNI and federation signatures.
It uses `tcp6` directly, ignores proxy environment variables and fails if
IPv6 is unavailable. It rejects IPv4 and IPv4-mapped IPv6 addresses. Verify
with a permitted event pull from a linked peer. Existing listeners, firewall
rules, VPN traffic, DNS resolver transport, Edge quota reporting and
`ara report` are independent.

### Локальный тест / Local test

На Linux с включённым `::1` из корня исходников / On Linux with `::1`
enabled, run from the source root.

```sh
go test -count=1 -v -run '^TestFederation(Address|IPv6)' ./internal/service
```
