package service

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"aravpn/internal/controlstore"
)

// SubscriptionLinkVault uses the same local operator key for CLI and panel.
// The caller supplies distinct authenticated data for each kind of link.
func (s StateDir) SubscriptionLinkVault() (cipher.AEAD, error) {
	key, err := LoadOrCreatePrivateValue(s.Root, "subscription-links.key", "", 32)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(key)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// LoadOrCreatePrivateValue publishes a fully written file without replacing an existing
// value, including when first startup overlaps with installer initialization.
func LoadOrCreatePrivateValue(dir, name, pathPrefix string, size int) (string, error) {
	path := filepath.Join(dir, name)
	read := func() (string, error) {
		info, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() > 4096 {
			return "", fmt.Errorf("%s must be a regular 0600 file", name)
		}
		value, err := os.ReadFile(path)
		return strings.TrimSpace(string(value)), err
	}
	if value, err := read(); !errors.Is(err, os.ErrNotExist) {
		return value, err
	}

	value, err := controlstore.RandomSecret(size)
	if err != nil {
		return "", err
	}
	if pathPrefix != "" {
		value = "/" + pathPrefix + value
	}
	f, err := os.CreateTemp(dir, ".admin-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	if _, err = fmt.Fprintln(f, value); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	if err := os.Link(f.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return read()
		}
		return "", err
	}
	d, err := os.Open(dir)
	if err != nil {
		return "", err
	}
	defer d.Close()
	return value, d.Sync()
}
