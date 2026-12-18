package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"testing"

	"aravpn/core/fedauth"
	"aravpn/internal/controlstore"
	"aravpn/internal/service"
)

// Emulate editing only the delivery setting in a pre-existing, non-default
// order. The panel cannot represent this byte cap exactly as a JS Number.
func TestPanelEditStableProfiles(t *testing.T) {
	t.Setenv("ARA_LOCAL_SUB_EDGE", "edge")
	t.Setenv("ARA_REQUIRE_SERVING_ROUTES", "")
	t.Setenv("ARA_LOCAL_SUB_RU_PORT", "29444")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	ident, err := fedauth.LoadOrCreate(dir, "owner")
	check(err)
	svc, err := service.New(service.StateDir{Root: dir})
	check(err)
	st, err := svc.OpenControlStore()
	check(err)
	defer st.Close()
	_, err = st.AddNodeFull("edge", "RU", "ru", 1, "edge.example:29443", "edge.example")
	check(err)
	_, err = st.AddNodeFull("nl", "NL", "foreign", 2, "", "")
	check(err)
	_, err = st.AddLink("edge", "nl", "tcp", 2, nil)
	check(err)
	big, zero, rate := int64(1<<54+3), int64(0), int64(9876544)
	inputs := []service.SubscriptionInput{
		{Kind: "transit", NodeID: "nl", EdgeNodeID: "edge", LimitBytes: &big, DownloadBPS: &rate, UploadBPS: &zero},
		{Kind: "direct", NodeID: "edge", LimitBytes: &zero},
		{Kind: "policy", NodeID: "edge"},
	}
	sub, _, err := svc.ProvisionLocalSubscription("demo", "Demo", nil, 0, inputs, nil, "edge", 29444)
	check(err)
	existing, err := st.ListSubscriptionProfiles(sub.ID)
	check(err)
	existing[0].LabelRU, existing[0].LabelEn = "Запасной вход", "Alternate"
	check(st.SetOwnedSubscriptionProfiles(sub.ID, ident.PanelID, existing))
	s := &server{svc: svc, store: st, stateDir: dir, panelIdent: ident}
	const path = "/api/v1/subscriptions/profiles"
	read := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleLocalSubscriptionProfiles(w, httptest.NewRequest("GET", path+"?id="+sub.ID, nil))
		var view struct {
			Revision string `json:"revision"`
		}
		check(json.Unmarshal(w.Body.Bytes(), &view))
		if w.Code != 200 || view.Revision == "" {
			t.Fatal("missing catalog revision")
		}
		return view.Revision
	}
	save := func(inputs []service.SubscriptionInput, status int) {
		t.Helper()
		b, err := json.Marshal(map[string]any{"id": sub.ID, "profiles": inputs})
		check(err)
		w := httptest.NewRecorder()
		s.handleLocalSubscriptionProfiles(w, httptest.NewRequest("POST", path, bytes.NewReader(b)))
		if w.Code != status {
			t.Fatalf("save HTTP %d want %d", w.Code, status)
		}
	}
	revision := read()
	for i := range inputs {
		inputs[i].Edit = &controlstore.ProfileEdit{Revision: revision, Seq: existing[i].Seq, KeepName: true, KeepVolume: true}
		inputs[i].LimitBytes = nil
	}
	inputs[0].Transport = "both"
	save(inputs, 200)
	existing[0].Transport = "both"
	readRows := func() []controlstore.SubscriptionProfile {
		t.Helper()
		rows, err := st.ListSubscriptionProfiles(sub.ID)
		check(err)
		return rows
	}
	if !reflect.DeepEqual(readRows(), existing) {
		t.Fatal("delivery edit changed other settings")
	}
	// A second tab with an older revision cannot silently drop a route.
	save(inputs[:2], 409)
	revision = read()
	for i := range inputs {
		inputs[i].Edit.Revision = revision
	}
	// An ingress port remap under an existing form would change the grant.
	t.Setenv("ARA_LOCAL_SUB_RU_PORT", "29449")
	save(inputs, 409)
	if !reflect.DeepEqual(readRows(), existing) {
		t.Fatal("rejected update modified catalog")
	}
	t.Setenv("ARA_LOCAL_SUB_RU_PORT", "29444")
	inputs[0].Edit.KeepName = false
	inputs[0].ClientName = "Custom"
	inputs[0].Edit.KeepVolume = false
	inputs[0].LimitBytes = &zero
	save(inputs, 200)
	existing[0].LabelRU, existing[0].LabelEn, existing[0].LimitBytes = "Custom", "Custom", &zero
	if !reflect.DeepEqual(readRows(), existing) {
		t.Fatal("explicit name or volume edit lost")
	}
}
