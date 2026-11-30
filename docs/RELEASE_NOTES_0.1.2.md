# ARA VPN 0.1.2 · стабильный запуск после роста трафика

Исправление аварийной остановки VPN при восстановлении большого журнала учёта.

- **Меньше памяти при старте.** Журнал обрабатывается потоково, без загрузки
  целиком для каждого счётчика квоты.
- **Обслуживание встроено в Edge.** Завершённые месяцы UTC архивируются
  автоматически, с проверенной полной копией перед заменой. Текущий расход
  и открытые резервы сохраняются; архивы хранятся 100 дней.
- **Чище список устройств.** Устройства архивированных аккаунтов скрыты,
  исторические данные остаются доступны в базе.
- **Без перевыпуска доступа.** Подписочные ссылки, ключи и конфигурации
  сохраняются. Дополнительный таймер или Python не требуется.

Пакеты Debian: **amd64 (Intel/AMD 64-bit)** и **armhf (ARMv7)**.
Сторонний транспортный движок и зависимости не обновлялись.

[Обновление и резервная копия](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.2/docs/RELEASE_0.1.2.md) ·
[Проверки](https://github.com/ARA-VPN-Project/ARA-VPN/blob/v0.1.2/docs/ACCEPTANCE_0.1.2.md).

### English

Fixes Edge startup memory exhaustion caused by a large traffic journal.
Streaming replay and built-in monthly archival preserve current quota state,
existing subscription links and client keys. Archived accounts no longer leave
devices in the normal list. Debian amd64 and ARMv7 packages; pinned third-party
engine and dependencies are unchanged. Back up state before upgrading and
restart only previously active ARA units.
