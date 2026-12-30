# Обновление после долгого перерыва

Сервер простоял месяц, а `ara update check` отклоняет сохранённый ZIP. Обычно достаточно скачать свежий архив той же версии. Внутри вы найдёте те же пакеты Debian с новой меткой времени. Перед установкой ARA проверит подписи, срок действия, версию, размер и контрольную сумму каждого нужного пакета.

[Страница загрузки](https://ara-vpn-project.github.io/ARA-VPN/) · [English](#english)

**Установленная ARA продолжает работать, когда у ZIP истекает срок действия.** Ежедневно обновлять сервер не требуется. Для следующей установки берите архив по ссылке из таблицы. В GitHub Releases хранится исходный ZIP с меткой времени на день выпуска.

## Выберите версию

| Задача | HTTPS-адрес |
| --- | --- |
| Проверить последний стабильный выпуск | [stable.zip](https://ara-vpn-project.github.io/ARA-VPN/stable.zip) |
| Перейти на 0.1.4 | [ARA-VPN-0.1.4.zip](https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.4.zip) |
| Перейти на 0.1.5 | [ARA-VPN-0.1.5.zip](https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.5.zip) |
| Перейти на 0.1.6 | [ARA-VPN-0.1.6.zip](https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.6.zip) |
| Перейти на 0.1.7 | [ARA-VPN-0.1.7.zip](https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.7.zip) |

Для запланированного обновления используйте ссылку с номером версии. Адрес `stable.zip` всегда указывает на последний стабильный выпуск и может измениться между проверкой и установкой. После успешного обновления на 0.1.7 клиент отклонит попытку установить более раннюю версию через этот канал.

На узле с командой `ara` проверьте доступность и выбранную версию без установки.

```sh
url=https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.7.zip
sudo ara update check --url "$url"
```

Сохраните базу и конфигурацию. Выберите время перезапуска, проверьте список установленных компонентов и подготовьте откат по [инструкции](RELEASE_0.1.7.md). Только после этого выполните следующую команду.

```sh
sudo ara update apply --url "$url" --install
```

В версиях до 0.1.5 при отсутствии `/etc/ara/update-root.keys` добавьте к обеим командам `--trusted-root /путь/к/update-root.keys`. Получите открытый ключ из [проверенного выпуска](PUBLICATION.md). SHA-256 исходного файла для 0.1.4 и 0.1.5 равен `68fb8d67e83cb6246484cc9db113dad7f566f932b5ad475640080c642131eb22`. Сохраните локальный ключ, если он уже настроен. В 0.1.5 поставляемый с CLI ключ используется только при отсутствии локального файла и явного пути.

Если на выходе установлен только `ara-engine`, возьмите [проверенный пакет Debian](PUBLICATION.md). Это также способ обновиться без доступа к каналу. Если вы дали службам собственные имена, отдельно убедитесь, что после установки запущены новые программы.

**Почему у двух ZIP одной версии разные контрольные суммы?** В GitHub Releases хранится исходный архив. Для страницы загрузки мы упаковываем те же пакеты отдельно и обновляем подписанную метку времени. Сумма всего архива может отличаться уже в день выпуска. Проверяйте файлы из GitHub Releases по подписанному списку `RELEASE-SHA256SUMS`, а ZIP со страницы загрузки — командой `ara update check`.

## Как устроен канал

- Четыре роли используют разные ключи. Открытый корневой ключ остаётся прежним. Ключи корня, списка пакетов, снимка и подписи манифеста выпуска хранятся вне GitHub.
- Издатель подписывает список пакетов и снимок на 180 дней, корень на 365 дней. Для каждого нового поколения зарезервированы 10 000 номеров меток времени. Счётчик совместим с 32-битными клиентами.
- [Задание GitHub Actions](https://github.com/ARA-VPN-Project/ARA-VPN/actions/workflows/channel.yml) запланировано каждые шесть часов и запускается при обновлении утверждённого набора. Запуски по расписанию иногда задерживаются. Ему доступен только отдельный ключ метки времени. Метка действует до суток в пределах срока снимка. Задание заново сверяет все 12 пакетов и публикует проверенные ZIP и страницу загрузки.
- Пропущенный запуск восполняется при следующей проверке. После долгого простоя служба использует действующие подписи издателя. Просроченный снимок требует нового подписанного поколения. За 30 дней до окончания срока в журнале задания появляется предупреждение.
- Если загрузка или проверка завершилась ошибкой, сохраните установленную версию. Проверьте часы узла и статус задания. При необходимости используйте подписанные пакеты Debian. Не отключайте проверку времени, подписей или TLS и не очищайте сохранённое состояние доверия.

## Для издателя

Проверяйте [задания по расписанию](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule). В открытом репозитории после 60 дней без активности GitHub может отключить расписание. В этом случае снова включите задание и запустите его вручную. Для независимого зеркала предусмотрены таймер systemd и пример Caddy в [deploy/update-channel](../deploy/update-channel/).

1. Подготовьте подписанный выпуск с помощью `ara-release -tuf-keys-dir`, указав `-tuf-version` строго больше предыдущего поколения. Для ключа метки времени можно задать отдельный `-tuf-timestamp-file`. Поколение 4 зарезервировано для 0.1.4, поколение 5 для 0.1.5, поколение 6 для 0.1.6, поколение 7 для 0.1.7. Файлы ключей должны быть доступны только их владельцу.
2. При подготовке выпуска поместите в `release/channel/X.Y.Z` три открытых подписанных документа из ZIP — `root.json`, `snapshot.json`, `targets.json`. Проверьте список изменений, согласуйте с VERSION и сохраните старые поддерживаемые версии. Следующее поколение нужно подписывать вместе с выпуском. Ежедневных ручных операций с ключами нет.
3. Опубликуйте файлы выпуска до обновления main. Для Pages выберите GitHub Actions и разрешите развёртывание из main. Для окружения `ara-channel` ограничьте доступ основной веткой и задайте секрет `ARA_TIMESTAMP` с отдельным 32-байтным ключом метки времени в hex. Не добавляйте другие ключи. Проверьте анонимную загрузку и `ara update check` для всех версий.
4. Для автономного зеркала запустите `python3 release/prepare-channel.py --help`. Сценарий проверяет подписанный список файлов с заранее доверенным списком издателей. Для старого выпуска с суточным снимком однократно переиздайте метаданные офлайн через `--keys`, `--tool` и `--timestamp-file`. Новые выпуски используют готовые подписи. Переносите только каталоги версий в `/srv/ara-approved` атомарным переименованием. Служба без сетевого доступа работает от отдельного пользователя `ara-refresh` и получает единственный закрытый ключ через LoadCredential. Публикуйте только ZIP по HTTPS.
5. Если новый выпуск задерживается, заблаговременно продлите офлайн-подписи, сохраняя порядок поколений всех поддерживаемых версий. При ошибке исправьте источник и повторите задание. Не возвращайте уже принявшим новую версию клиентам старые подписи.

## English

[Download page](https://ara-vpn-project.github.io/ARA-VPN/#en) · [Upgrade to 0.1.7 and recover a node](RELEASE_0.1.7.en.md) · [Versioned 0.1.7 ZIP](https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.7.zip)

**You can leave an installed server running.** The 24-hour timestamp applies when you install from a ZIP. If a copy you saved last month has expired, download a fresh ZIP for the same release. The packages stay the same.

### Which download should I use?

- To see the latest stable version, check [stable.zip](https://ara-vpn-project.github.io/ARA-VPN/stable.zip). Its target changes with each release.
- To upgrade during a maintenance window, use the same [versioned URL](https://ara-vpn-project.github.io/ARA-VPN/ARA-VPN-0.1.7.zip) for the check and the installation. Follow the [backup and recovery steps](RELEASE_0.1.7.en.md).
- If a host runs only `ara-engine`, use a [verified Debian package](PUBLICATION.md#english). This is also an option if the update channel is unavailable.

**Why can two ZIPs for the same version have different checksums?** GitHub Releases keeps the original archive. The download page packages the same Debian files separately and refreshes the signed timestamp. The ZIP checksums can differ even on release day. Use the signed `RELEASE-SHA256SUMS` list for GitHub Releases and `ara update check` for the ZIP from the download page.

Clients older than 0.1.5 need a trusted root file from a verified release. Keep your local override if you have one.

### How long do the signatures last?

[GitHub Actions](https://github.com/ARA-VPN-Project/ARA-VPN/actions/workflows/channel.yml) is scheduled to check all 12 packages and renew the timestamp every six hours. Runs can start late. The job holds a separate key that signs timestamps only. The publisher signs the snapshot and package list offline for 180 days and the root for 365 days. The job logs a warning when fewer than 30 days remain on the snapshot.

If verification fails, keep the current installation. Check the server clock and the latest workflow run. Keep signature, time and TLS checks enabled.

**For maintainers.** GitHub [disables scheduled workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule) in public repositories after 60 days of inactivity. If this happens, re-enable the workflow, run it manually and verify the downloads. For an independent mirror, see the [systemd timer and Caddy example](../deploy/update-channel/).
