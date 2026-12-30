# Как сообщить о проблеме безопасности

[English](#english) · [Поддерживаемая версия 0.1.7](docs/RELEASE_0.1.7.md)

Если вы увидели чужую подписку, получили доступ за пределами своей роли или заметили другую проблему с безопасностью, отправьте [закрытый отчёт через GitHub](https://github.com/ARA-VPN-Project/ARA-VPN/security/advisories/new). В репозитории эту форму можно открыть через **Security → Report a vulnerability**.

Укажите версию ARA, роль узла и условия, при которых возникла проблема. Опишите, какие действия разрешала ваша учётная запись и что вы смогли сделать сверх этого. Если есть пример, замените реальные адреса и имена вымышленными.

Перед отправкой уберите из текста, журналов и снимков экрана пароли, закрытые ключи, QR-коды, адрес панели, ссылки подписок и данные пользователей.

Мы проверяем зависимости, исходники и подписи для каждой сборки. Обновляйте движок из [проверенных пакетов](docs/PUBLICATION.md), чтобы сохранить согласованные версии компонентов.

## English

If you find a security issue in [ARA VPN 0.1.7](docs/RELEASE_0.1.7.en.md), [send a private report](https://github.com/ARA-VPN-Project/ARA-VPN/security/advisories/new) through **Security → Report a vulnerability** in this repository.

Include the ARA version, node role and circumstances. Tell us what access you expected and what actually happened. A short example using invented hostnames and accounts helps us reproduce the issue.

Remove passwords, private keys, QR codes, dashboard URLs, subscription links and personal data from logs and screenshots before sending them. Use [verified release packages](docs/PUBLICATION.md#english) to keep the engine and other components on tested versions.
