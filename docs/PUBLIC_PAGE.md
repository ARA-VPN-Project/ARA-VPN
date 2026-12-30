# Стартовая страница ARA 0.1.7

[English](#english)

Откройте домен без адреса панели. Это страница, которую увидит любой посетитель. В разделе **Настройки → Стартовая страница** можно оставить нейтральную заглушку, выбрать Index или написать свой текст.

В заголовке поместится до 120 символов, в основном тексте до 6000. Переносы строк сохраняются. HTML и скрипты не исполняются. Храните адрес панели, ключи и ссылки подписок отдельно от публичного текста.

После сохранения откройте корень сайта в другом браузере. Перезапуск не нужен. При смене языка панели ваш текст остаётся прежним. Настройки хранятся в `public-page.json` в каталоге состояния панели и входят в резервную копию.

Для CLI подготовьте JSON с полями `mode` (`neutral`, `custom` или `index`), `title` и `text`. Выполните команду от имени пользователя панели, указав свой путь к файлу.

```sh
ara-control --state-dir /var/lib/ara-control --set-public-page /path/to/page.json
```

Запросы GET и POST к `/api/v1/public-page` требуют прав администратора. Для сеанса браузера нужна защита CSRF.

## Страны

В форме добавления узла выберите страну по названию. Панель подставит двухбуквенный код. Это подпись для администратора. Роль узла задайте отдельно, а географию выхода проверьте по фактическому IP.

## English

Anyone who visits the site root can see the public page. Under **Settings → Start page**, choose the neutral page, your own text or Index. The title accepts up to 120 characters and the body up to 6,000. Line breaks are preserved. HTML and scripts stay plain text. Keep dashboard URLs, keys and subscription links off this page.

Save and open the site root in another browser. The change takes effect immediately. Switching the dashboard language leaves your text as written. The panel stores `public-page.json` in its state directory and includes it in backups.

For the CLI, prepare a JSON file with `mode` (`neutral`, `custom` or `index`), `title` and `text`. Run the following as the panel service user with your file path.

```sh
ara-control --state-dir /var/lib/ara-control --set-public-page /path/to/page.json
```

GET and POST requests to `/api/v1/public-page` require administrator access. Browser sessions also require CSRF protection.

When adding a node, choose the country by name. The panel fills in the two-letter code as a label. Select the role separately and verify the location using the actual exit IP.
