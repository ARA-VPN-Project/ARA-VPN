package main

func routePresetDialog(lang string) string {
	return `<dialog class="network-dialog preset-dialog" id="route-presets" aria-labelledby="route-presets-title">
<form onsubmit="submitRoutePresets(event)">
<div class="preset-scroll">
<header><h2 id="route-presets-title">` + pi(lang, "Пресеты маршрутизации", "Routing presets") + `</h2>
<p>` + pi(lang, "Выберите подборку, затем проверьте сервисы и домены. Правила попадут в черновик.", "Choose a collection, then review its services and domains. Rules are added to the draft.") + `</p></header>
<div class="preset-packs">
<button type="button" onclick="choosePresetPack('mainstream')">` + pi(lang, "Зарубежные сервисы без категории 18+", "All foreign except 18+") + `</button>
<button type="button" class="secondary" onclick="choosePresetPack('maximum')">` + pi(lang, "Максимум · включая 18+", "Maximum · includes 18+") + `</button>
<button type="button" class="secondary" onclick="choosePresetPack('software')">` + pi(lang, "Программы и обновления", "Software and updates") + `</button>
<button type="button" class="secondary" onclick="choosePresetPack('games')">` + pi(lang, "Игры", "Games") + `</button>
<button type="button" class="secondary" onclick="choosePresetPack('ai-full')">` + pi(lang, "Все сервисы ИИ", "All AI") + `</button>
<button type="button" class="secondary" onclick="choosePresetPack('clear')">` + pi(lang, "Снять выбор", "Clear selection") + `</button>
<button type="button" class="secondary" onclick="choosePresetPack('stream')">` + pi(lang, "Стриминговые сервисы", "Streaming+") + `</button>
<button type="button" class="secondary" onclick="choosePresetPack('ai')">` + pi(lang, "ИИ", "AI") + `</button>
<button type="button" class="secondary" onclick="choosePresetPack('google')">` + pi(lang, "Сервисы Google", "All Google") + `</button>
<button type="button" class="secondary" onclick="choosePresetPack('attachment')">` + pi(lang, "Подборка 0.1.2", "0.1.2 collection") + `</button>
<button type="button" class="secondary" onclick="choosePresetPack('social-games')">TikTok · Brawl Stars</button>
<button type="button" class="secondary" onclick="choosePresetPack('adult')">18+ · Pornhub · XVideos</button>
</div>
<p class="muted">` + pi(lang, "В подборку «Максимум» входят сервисы 18+, банки и обновления программ. Каждая полная подборка заменяет текущий выбор. Российские сервисы для доступа без VPN выберите отдельно.",
		"Maximum includes 18+, banking and software updates. Both full collections replace the selection. Select Russian services without VPN separately.") + `</p>
<label>` + pi(lang, "Поиск по сервису, домену или IP-сети", "Find a service, domain or IP network") + `
<input type="search" class="preset-search" oninput="filterRoutePresets(this.value)"></label>
<p class="muted preset-no-results" hidden>` + pi(lang, "Совпадений нет", "No matches") + `</p>
<div class="preset-list" onchange="updatePresetCount()"></div>
<p class="muted">` + pi(lang, "Новые правила добавляются в конец списка. Режим «Без VPN» направляет трафик напрямую с устройства через клиент ARA. Вход в учётную запись и работу звонков проверьте отдельно.",
		"Existing rules stay ahead of presets. Without VPN uses the ARA client's local network. Domain rules do not guarantee sign-in or calls.") + `</p>
</div><p class="form-status" role="status"></p><footer class="settings-actions">
<button type="button" data-preset-cancel class="secondary" onclick="this.form.parentElement.close()">` + pi(lang, "Отмена", "Cancel") + `</button>
<button type="submit">` + pi(lang, "Добавить в черновик", "Add to draft") + `</button></footer>
</form></dialog>`
}
