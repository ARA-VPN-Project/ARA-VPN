package main

func networkFormActions(lang, ru, en string) string {
	return `<p class="form-status" role="status"></p><footer class="settings-actions">
<button type="button" class="secondary" onclick="this.form.parentElement.close()">` + pi(lang, "Отмена", "Cancel") + `</button>
<button type="submit">` + pi(lang, ru, en) + `</button></footer>`
}

func networkGuide(lang string) string {
	return `<dialog class="network-dialog network-guide" id="network-guide" aria-labelledby="network-guide-title">
<header class="guide-heading"><div><h2 id="network-guide-title">` + pi(lang, "Настройка двух узлов", "Set up two nodes") + `</h2>
<p>` + pi(lang, "Клиент → входной узел → выходной узел → интернет", "Client → ingress → foreign exit → internet") + `</p></div>
<form method="dialog"><button class="secondary">` + pi(lang, "Закрыть", "Close") + `</button></form></header>
<section class="guide-tls"><h3>` + pi(lang, "Сначала выберите адрес панели", "First choose a Control Center address") + `</h3>
<ul><li>` + pi(lang, "Если есть домен, укажите IP-адрес сервера в DNS, настройте HTTPS на прокси и проверьте сертификат. Задайте адрес панели параметром --admin-origin или в файле admin.origin. Чтобы получить ссылку, логин и пароль, используйте --admin-credentials.",
		"With a domain: point DNS at the server, configure HTTPS on the proxy, and verify the certificate. Set the origin using --admin-origin or admin.origin, then use --admin-credentials to get the link, username, and password.") + `</li>
<li>` + pi(lang, "Если домена нет, настройте HTTPS для IP-адреса и включите этот адрес в поле SAN сертификата. Если сертификат выдан частным центром сертификации, добавьте его корневой сертификат в доверенные на обеих панелях и клиентских устройствах. Для входа и связи панелей используйте https://IP. Адрес подписок задайте в разделе «Настройки».",
		"Without a domain: configure HTTPS on the IP address. The certificate must include that IP in its SAN. For a private CA, install it in the trust stores of both panels and connecting devices. Use https://IP for Control Center and federation, and set the subscription origin in Settings.") + `</li>
<li>` + pi(lang, "Для локального управления можно открыть HTTP через SSH-туннель. Для связи разных панелей по сети нужен HTTPS, в том числе поверх OpenVPN или WireGuard.",
		"For local management, you can open HTTP through an SSH tunnel. Panel federation across hosts requires HTTPS, including over OpenVPN or WireGuard.") + `</li></ul>
</section>
<ol class="setup-steps">
<li><strong>` + pi(lang, "Настройте выходной узел (Exit)", "Prepare the foreign Exit") + `</strong><p>` + pi(lang,
		"Добавьте узел de-exit и укажите его доменное имя или IP-адрес. Для VLESS с TLS, Trojan или Hysteria2 выпустите сертификат на этот адрес. Для OpenVPN используйте сертификаты туннеля, для WireGuard — ключи.",
		"Register de-exit and choose a DNS name or IP address for the node. For VLESS, Trojan or Hysteria2, issue a certificate for this hostname and configure the exit. Use your tunnel PKI for OpenVPN and keys for WireGuard.") + `</p></li>
<li><strong>` + pi(lang, "Настройте входной узел (Edge)", "Prepare the ingress Edge") + `</strong><p>` + pi(lang,
		"Добавьте узел ru-edge. Выпустите отдельный сертификат для входного сервера. Командой ara node set-ingress укажите публичный адрес, порт и имя сервера из сертификата.",
		"Register ru-edge and issue a separate certificate for the ingress address. Set its public address, port and TLS name with ara node set-ingress.") + `</p></li>
<li><strong>` + pi(lang, "Свяжите входной и выходной узлы", "Connect Edge → Exit") + `</strong><p>` + pi(lang,
		"Создайте профиль транзита и связь ru-edge → de-exit. Для существующего OpenVPN или WireGuard укажите SOCKS5 и интерфейс в --backbones-file. На панели подготовьте и примените план входного узла, затем выполните на этом узле ara edge sync.",
		"Create a transit profile and link ru-edge → de-exit. For an existing OpenVPN or WireGuard tunnel, specify its SOCKS5 endpoint and interface in --backbones-file. Create and apply the Edge plan in the control state, then run ara edge sync on ingress.") + `</p></li>
<li><strong>` + pi(lang, "Настройте маршруты и проверьте подключение", "Configure routes and verify access") + `</strong><p>` + pi(lang,
		"В «Маршруты → Пресеты» выберите группы, раскройте список доменов и добавьте их в черновик. Проверьте тестовые адреса и сохраните правила. Обновите конфигурацию входного узла и клиента. Убедитесь с клиентского устройства, что трафик идёт через нужный выход.",
		"In Routes → Presets, select groups, review their domains and add them to the draft. Test addresses, apply the rules and deploy policy to Edge and the client. Then check the exit on a live connection.") + `</p></li>
</ol>
<section class="guide-tls"><h3>` + pi(lang, "Выпуск TLS-сертификатов для обоих узлов", "Issue TLS on each node") + `</h3>
<p>` + pi(lang, "Выполните команду сначала на выходном узле, затем на входном. Для каждого узла укажите его домен. Сертификат панели настройте отдельно на обратном прокси.",
		"Run this on Exit with its hostname, then on Edge with its own hostname. Configure the Control Center HTTPS certificate separately on its proxy.") + `</p>
<pre><code>ara --state-dir /path/to/private-state tls renew \
  --acme-dir https://acme-v02.api.letsencrypt.org/directory \
  --hostname exit.example.com</code></pre>
<p>` + pi(lang, "Для проверки HTTP-01 домен должен указывать на нужный узел. Порт 80/TCP должен быть доступен из интернета. Если его уже обслуживает сайт, используйте его ACME-клиент или DNS-01 и импортируйте PEM через ara tls import.",
		"For HTTP-01, DNS must resolve to the corresponding node and public TCP 80 must be reachable. If an existing site uses it, use its ACME client or DNS-01 and import the PEM via ara tls import.") + `</p>
</section>
</dialog>`
}
