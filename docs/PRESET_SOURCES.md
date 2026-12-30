# Источники и границы пресетов ARA VPN

Пресет помогает добавить сразу несколько правил для одного сервиса. Перед применением просмотрите домены. Например, если вам нужно изменить маршрут для видеосервиса, проверьте, куда пойдут запросы к его API и к серверам с видео.

Каталог хранится в [route_presets.json](../cmd/ara-control/route_presets.json). Поля `extra_suffix` и `extra_exact` расширяют существующие наборы. У старых правил сохранены имена, действия, отдельные списки прямого доступа и ограничения резервного маршрута. Дополнительные сервисы отмечены отдельно. Один и тот же сервис может входить в несколько подборок.

## Как отбирались домены

Для выделенных сервисов использованы базовые домены с поддоменами, чтобы охватить API, авторизацию, игровые ресурсы, загрузку моделей и передачу мультимедиа. Для стороннего хранилища или общей сети доставки добавлены отдельные имена узлов. Например, правило для файлов релизов GitHub не должно менять маршрут соседнего бакета S3. Общие суффиксы Amazon S3, Azure Blob, CloudFront, Akamai, Fastly и Cloudflare R2 в дополнения не включались.

Уже существующие широкие правила вроде `googleapis.com`, `appspot.com` и `github.io` применяются также к проектам других пользователей этих платформ. Перед объединением пакетов проверьте пересечения с локальными исключениями. Дополнительные пакеты не являются списками доверия или блокировки. Включение профиля меняет маршрут совпавших запросов.

## Проверенные справочники

- Для ChatGPT, Codex и загрузки файлов использованы [рекомендации OpenAI](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps) и [дополнительные адреса OpenAI в V2Fly](https://github.com/v2fly/domain-list-community/blob/master/data/openai). Сервисы диагностики сохранены в отдельной группе поддержки.
- Для Claude сверены [документация Anthropic](https://support.claude.com/en/articles/12111783-create-and-edit-files-with-claude) и [список Anthropic](https://github.com/v2fly/domain-list-community/blob/master/data/anthropic). Для моделей и инструментов разработки использованы [загрузка моделей Hugging Face](https://huggingface.co/docs/hub/main/models-downloading), [адреса GitHub Copilot](https://docs.github.com/en/copilot/reference/copilot-allowlist-reference), [требования Microsoft Copilot](https://learn.microsoft.com/en-us/copilot/plan/microsoft-copilot-requirements) и [общий каталог ИИ V2Fly](https://github.com/v2fly/domain-list-community/blob/master/data/category-ai-!cn) вместе с указанными там списками поставщиков.
- Для загрузки пакетов и обновлений сверены [Docker Desktop](https://docs.docker.com/desktop/setup/allow-list/), [сетевая конфигурация VS Code](https://code.visualstudio.com/docs/setup/network), [GitHub](https://github.com/v2fly/domain-list-community/blob/master/data/github), [JetBrains](https://github.com/v2fly/domain-list-community/blob/master/data/jetbrains) и [Microsoft Dev](https://github.com/v2fly/domain-list-community/blob/master/data/microsoft-dev).
- Для игр проверены [Supercell](https://github.com/v2fly/domain-list-community/blob/master/data/supercell), [Roblox](https://github.com/v2fly/domain-list-community/blob/master/data/roblox), [Steam](https://github.com/v2fly/domain-list-community/blob/master/data/steam), [Epic Games](https://github.com/v2fly/domain-list-community/blob/master/data/epicgames), [Riot](https://github.com/v2fly/domain-list-community/blob/master/data/riot), [Mojang](https://github.com/v2fly/domain-list-community/blob/master/data/mojang), [Xbox](https://github.com/v2fly/domain-list-community/blob/master/data/xbox), [PlayStation](https://github.com/v2fly/domain-list-community/blob/master/data/playstation), [Nintendo](https://github.com/v2fly/domain-list-community/blob/master/data/nintendo) и [EA](https://github.com/v2fly/domain-list-community/blob/master/data/ea). Пакет Brawl Stars ограничивает адреса в общей зоне supercell.com конкретными именами.
- Для общения и просмотра медиа сверены [TikTok](https://github.com/v2fly/domain-list-community/blob/master/data/tiktok), [Discord](https://github.com/v2fly/domain-list-community/blob/master/data/discord), [YouTube](https://github.com/v2fly/domain-list-community/blob/master/data/youtube), [Spotify](https://github.com/v2fly/domain-list-community/blob/master/data/spotify), [Twitch](https://github.com/v2fly/domain-list-community/blob/master/data/twitch), [Netflix](https://github.com/v2fly/domain-list-community/blob/master/data/netflix), [Disney](https://github.com/v2fly/domain-list-community/blob/master/data/disney), [HBO](https://github.com/v2fly/domain-list-community/blob/master/data/hbo) и [Prime Video](https://github.com/v2fly/domain-list-community/blob/master/data/primevideo). Другие дополнения сверены с одноимёнными сервисами в [открытом справочнике V2Fly](https://github.com/v2fly/domain-list-community/tree/master/data).

## Ограничения проверки

Справочники меняются. Точные адреса CDN могут устареть, а динамические имена и соединения напрямую по IP требуют отдельной проверки. Выбор маршрута по домену сам по себе не подтверждает прохождение UDP, звонка или игрового сеанса. В этой проверке не выполнялись запросы к рабочим узлам или контенту сервисов.

Локальные тесты собирают пакеты в черновик, проверяют совпадения доменов, отсутствие совпадений у соседних пользователей CDN, прямой маршрут и повторное добавление. Команда для проверки из корня проекта

```sh
go test ./cmd/ara-control -run 'Preset|Pack|Catalog' -count=1
```
