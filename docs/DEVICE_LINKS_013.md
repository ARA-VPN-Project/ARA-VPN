# ARA 0.1.7 · Ссылки устройств / Device links

## Русский

Если у человека два телефона, дайте каждому свою ссылку. Тогда потерянный телефон можно отключить отдельно. В карточке подписки выберите **Добавить устройство**, задайте имя и передайте владельцу новую ссылку или QR-код в личном сообщении. Для другого человека [создайте отдельную подписку](USE_CASES.md#как-дать-доступ-близким).

**Ссылка устройства** повторно открывает ту же ссылку. Смена формата QR сохраняет её ключ. Для устройства без собственной ссылки первое открытие создаёт её. Если панель хранит только хеш, например после обновления с 0.1.2, она предложит перевыпуск. Отмена сохраняет все действующие ссылки.

**Перевыпустить ссылку** требует подтверждения. Сразу после замены все предыдущие ссылки этого устройства в данной подписке перестают обновляться. Передайте новую ссылку владельцу. Основная ссылка, прочие устройства и другие подписки остаются прежними. Проверьте обновление новой ссылки в приложении. Прежняя должна вернуть HTTP 401.

**Если ключ попал к постороннему**, выберите **Отозвать устройство** и создайте новое. Замена ссылки сохраняет UUID и не отключает уже загруженные конфигурации. Отзыв устройства действует во всех подписках его аккаунта.

## English

Give each phone its own link so you can revoke a lost device separately. In the subscription card, select **Add device**, enter a name and send the new link or QR code privately to the owner. For another person, [issue a separate subscription](USE_CASES.en.md#sharing-access-with-friends-and-family).

**Device link** reopens the same URL. Switching QR format keeps its token. Opening a device that has never had a URL creates its first one. A panel holding only hashes, as after a 0.1.2 upgrade, prompts before reissuing. Cancel to leave all existing URLs valid.

**Reissue link** requires confirmation. All previous links for this device within this subscription immediately stop refreshing. Give the new URL to the owner. The main URL, other devices and other subscriptions stay unchanged. Refresh the new URL in the app. A request to the previous URL should return HTTP 401.

**If a credential leaked**, select **Revoke device** and provision a replacement. Link reissue preserves the UUID and previously downloaded configurations still work. Revocation affects the device across all subscriptions for its account.

## CLI и API / CLI and API

Запускайте CLI от пользователя службы с каталогом состояния панели. Вывод содержит секреты. Не сохраняйте его в журналах. Первая команда показывает ссылку или впервые выдаёт её. Вторая немедленно заменяет прежние ссылки.

Run the CLI as the panel service user with its state directory. Keep output containing secrets out of logs. The first command shows the URL or issues it on first use. The second immediately replaces prior URLs.

```sh
ara subscription device-link --id SUB --device DEV --json
ara subscription device-link --id SUB --device DEV --rotate --json
```

| POST `/api/v1/subscriptions/device-access` | Действие | Action |
|---|---|---|
| `id`, `name`, `action=add` | Создать устройство и ссылку | Provision device and URL |
| `id`, `device_id`, `action=link` | Показать или выдать впервые | View or issue first URL |
| `id`, `device_id`, `action=rotate-link` | Перевыпустить после подтверждения | Reissue after confirmation |

Когда сохранённую копию прочитать нельзя, API при просмотре возвращает HTTP 200 и `requires_rotation=true` без URL. CLI возвращает `CONFLICT` и `error.params.requires_rotation=true`. Не запускайте перевыпуск автоматически. Сохраните файл `subscription-links.key` с правами 0600 в защищённой резервной копии вместе с состоянием панели. Токены устройств в базе зашифрованы с привязкой к паре подписки и устройства.

When a saved copy is unreadable, a view request returns HTTP 200 and `requires_rotation=true` without a URL. The CLI reports `CONFLICT` and `error.params.requires_rotation=true`. Never auto-rotate on this condition. Keep `subscription-links.key` with mode 0600 in the protected panel state backup. Stored device tokens are encrypted and bound to the subscription and device pair.
