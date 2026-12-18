package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"aravpn/internal/service"
)

var adminPathPattern = regexp.MustCompile(`^/[A-Za-z0-9_-]{1,80}$`)

func validateAdminPath(path string) error {
	if !adminPathPattern.MatchString(path) {
		return errors.New("admin path must be one URL segment with letters, digits, hyphens or underscores")
	}
	switch path {
	case "/api", "/sub", "/enroll", "/healthz":
		return errors.New("admin path is reserved")
	}
	return nil
}

func randomHex(size int) (string, error) {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

type adminAccess struct {
	path      string
	linkKey   string
	apiKey    string
	username  string
	password  string
	webSecret string
}

func initializeAdminAccess(dir, override string) (adminAccess, error) {
	var access adminAccess
	if override != "" {
		if err := validateAdminPath(override); err != nil {
			return access, err
		}
	}
	storedPath, err := privateValue(dir, "admin.path", "panel-", 16)
	if err != nil {
		return access, err
	}
	access.path = storedPath
	if override != "" {
		access.path = override
	}
	if err := validateAdminPath(access.path); err != nil {
		return access, err
	}
	if access.linkKey, err = privateValue(dir, "admin.link-key", "", 32); err != nil {
		return access, err
	}
	if decoded, err := hex.DecodeString(access.linkKey); err != nil || len(decoded) != 32 {
		return access, errors.New("invalid admin.link-key")
	}
	if access.apiKey, err = privateValue(dir, "control.token", "", 32); err != nil {
		return access, err
	}
	if len(access.apiKey) < 32 || subtleCompare(access.apiKey, access.linkKey) == 1 {
		return access, errors.New("invalid control.token")
	}
	for _, credential := range []struct {
		name   string
		size   int
		target *string
	}{
		{"admin.web-secret", 24, &access.webSecret},
		{"admin.username", 6, &access.username},
		{"admin.password", 24, &access.password},
	} {
		v, err := privateValue(dir, credential.name, "", credential.size)
		if err != nil {
			return access, err
		}
		decoded, err := hex.DecodeString(v)
		if err != nil || len(decoded) != credential.size {
			return access, fmt.Errorf("invalid %s", credential.name)
		}
		*credential.target = v
	}

	return access, nil
}

func privateValue(dir, name, pathPrefix string, size int) (string, error) {
	return service.LoadOrCreatePrivateValue(dir, name, pathPrefix, size)
}

func (a adminAccess) webPath() string { return a.path + "-" + a.webSecret }

func configuredAdminOrigin(dir, explicit string) (string, error) {
	origin := strings.TrimSpace(explicit)
	if origin == "" {
		b, err := os.ReadFile(filepath.Join(dir, "admin.origin"))
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		origin = strings.TrimSpace(string(b))
	}
	if origin == "" {
		return "", nil
	}
	return service.LinkOrigin(origin)
}
