package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aravpn/internal/webui"
)

func TestCandidatePanel(t *testing.T) {
	for _, lang := range []string{"ru", "en"} {
		s := &server{adminPath: "/demo"}
		page := webui.HTML(lang, "ARA", s.panelPage(lang))
		for _, item := range []string{"id=\"exit-live\"", "id=\"ac-hub\"", "id=\"ac-log\"", "id=\"event-links\"", "makeDelivery(profile)", "updateTransitStatus(nodes)", "checkClientPath(profile)", "previousDraft()", "api/v1/node-events", "choosePresetPack('maximum')", "exitPageWizard()", "/api/v1/panel/event-links", "affected_subscriptions"} {
			if !strings.Contains(page, item) {
				t.Errorf("%s missing %s", lang, item)
			}
		}
		if dir := os.Getenv("ARA_TEST_PANEL_OUT"); dir != "" {
			if err := os.WriteFile(filepath.Join(dir, "control-"+lang+".html"), []byte(page), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}
