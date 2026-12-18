package controlstore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func deviceTestVault(t *testing.T) cipher.AEAD {
	t.Helper()
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	b, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	v, err := cipher.NewGCMWithRandomNonce(b)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestDeviceLinkMigrationAndScopedRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	sub, main, err := st.ProvisionLocalSubscription("demo", "family", "owner", nil, 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	phone, first, err := st.ProvisionSubscriptionDevice(sub.ID, "owner", "phone")
	if err != nil {
		t.Fatal(err)
	}
	tablet, other, err := st.ProvisionSubscriptionDevice(sub.ID, "owner", "tablet")
	if err != nil {
		t.Fatal(err)
	}
	sibling, _, err := st.CreateSubscription("demo", "second", "owner", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	separate, err := st.IssueSubscriptionDeviceLink(sibling.ID, "owner", phone.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Reconstruct a 0.1.2 database with multiple valid hashes for one pair.
	if _, err = st.db.Exec("DROP TABLE subscription_device_link_vault; DROP INDEX subscription_device_pair"); err != nil {
		t.Fatal(err)
	}
	second, err := randomSecret(24)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.db.Exec("INSERT INTO subscription_device_links VALUES(?,?,?)", HashToken(second), sub.ID, phone.ID); err != nil {
		t.Fatal(err)
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.migrateSubscriptionActivity(); err != nil {
		t.Fatal(err)
	}
	check := func(token, subID, deviceID string) {
		t.Helper()
		got, d, err := st.FindSubscriptionDeviceLink(token)
		if subID == "" {
			if !errors.Is(err, sql.ErrNoRows) {
				t.Fatal("prior link still accepted")
			}
		} else if err != nil || got.ID != subID || d != deviceID {
			t.Fatal("device link binding changed")
		}
	}
	v := deviceTestVault(t)
	link := func(rotate bool) (string, error) {
		return st.SubscriptionDeviceLink(sub.ID, "owner", phone.ID, v, rotate)
	}
	if token, err := link(false); token != "" || !errors.Is(err, ErrDeviceLinkReissue) {
		t.Fatal("hash-only preview issued a replacement")
	}
	if _, err = st.SubscriptionDeviceLink(sub.ID, "stranger", phone.ID, v, true); err == nil {
		t.Fatal("foreign owner rotated")
	}
	check(first, sub.ID, phone.ID)
	check(second, sub.ID, phone.ID)
	next, err := link(true)
	if err != nil {
		t.Fatal(err)
	}
	check(first, "", "")
	check(second, "", "")
	check(next, sub.ID, phone.ID)
	check(other, sub.ID, tablet.ID)
	check(separate, sibling.ID, phone.ID)
	if current, err := st.FindSubscriptionByToken(main); err != nil || current.ID != sub.ID {
		t.Fatal("primary link invalidated")
	}
	if uuid, err := st.SubscriptionDeviceUUID(sub.ID, phone.ID, time.Now()); err != nil || uuid != phone.VlessUUID {
		t.Fatal("device key changed")
	}
	if got, err := link(false); err != nil || got != next {
		t.Fatal("QR preview changed the URL")
	}
	var sealed []byte
	if err := st.db.QueryRow("SELECT sealed FROM subscription_device_link_vault WHERE token_hash=?", HashToken(next)).Scan(&sealed); err != nil || bytes.Contains(sealed, []byte(next)) {
		t.Fatal("invalid encrypted copy")
	}
	if _, err = v.Open(nil, nil, sealed, deviceLinkContext(sub.ID, tablet.ID)); err == nil {
		t.Fatal("ciphertext accepted for a different device")
	}
	if _, err = st.SubscriptionDeviceLink(sub.ID, "owner", phone.ID, deviceTestVault(t), false); !errors.Is(err, ErrDeviceLinkReissue) {
		t.Fatal("wrong key caused implicit rotation")
	}
	if _, err = st.db.Exec("CREATE TRIGGER test_fail BEFORE INSERT ON subscription_device_link_vault BEGIN SELECT RAISE(ABORT,'vault unavailable'); END;"); err != nil {
		t.Fatal(err)
	}
	if token, err := link(true); err == nil || token != "" {
		t.Fatal("failed transaction leaked token")
	}
	if got, err := link(false); err != nil || got != next {
		t.Fatal("failed rotation lost old link")
	}
	if _, err = st.db.Exec("DROP TRIGGER test_fail"); err != nil {
		t.Fatal(err)
	}
	latest, err := st.IssueSubscriptionDeviceLink(sub.ID, "owner", phone.ID)
	if err != nil {
		t.Fatal(err)
	}
	check(next, "", "")
	check(latest, sub.ID, phone.ID)
	var count int
	if err := st.db.QueryRow("SELECT count(*) FROM subscription_device_link_vault").Scan(&count); err != nil || count != 0 {
		t.Fatal("obsolete ciphertext retained")
	}
}

func TestDeviceLinkSimultaneousFirstUse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.db")
	a, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	sub, _, err := a.ProvisionLocalSubscription("demo", "family", "owner", nil, 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	dev, _, err := a.CreateDevice("demo", "phone")
	if err != nil {
		t.Fatal(err)
	}
	v := deviceTestVault(t)
	results := make(chan string, 2)
	for _, st := range []*Store{a, b} {
		go func() {
			token, err := st.SubscriptionDeviceLink(sub.ID, "owner", dev.ID, v, false)
			if err != nil {
				t.Error(err)
			}
			results <- token
		}()
	}
	if left, right := <-results, <-results; left == "" || left != right {
		t.Fatal("first requests produced distinct URLs")
	}
	if err := a.SetSubscriptionDeviceExpiry(sub.ID, "owner", dev.ID, time.Now().Add(-time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	for _, rotate := range []bool{false, true} {
		if _, err := b.SubscriptionDeviceLink(sub.ID, "owner", dev.ID, v, rotate); err == nil {
			t.Fatal("expired credential returned")
		}
	}
}
