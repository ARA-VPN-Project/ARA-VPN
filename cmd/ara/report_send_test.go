package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aravpn/core/schema"
)

func TestReportConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private.json")
	c := reportConfig{"exit-one", "ara@exit-1.service", "https://control.example/", strings.Repeat("12", 32)}
	save := func(v reportConfig) {
		t.Helper()
		if os.WriteFile(path, mustJSON(v), 0600) != nil {
			t.Fatal("write")
		}
	}
	save(c)
	if got, ok := loadReportConfig(path); !ok || got.Origin != "https://control.example" {
		t.Fatal("private config")
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadReportConfig(path + ".link"); ok {
		t.Fatal("accepted symlink")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadReportConfig(path); ok {
		t.Fatal("accepted insecure permissions")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*reportConfig){
		func(x *reportConfig) { x.Token = "invalid" },
		func(x *reportConfig) { x.Node = "test/x" },
		func(x *reportConfig) { x.Unit = "*.service" },
		func(x *reportConfig) { x.Unit = "--all.service" },
		func(x *reportConfig) { x.Origin = "http://127.0.0.1" },
		func(x *reportConfig) { x.Origin = "https://id@control.example" },
		func(x *reportConfig) { x.Origin = "https://control.example/path" },
		func(x *reportConfig) { x.Origin = "https://control.example?token=hidden" },
	} {
		bad := c
		change(&bad)
		save(bad)
		if _, ok := loadReportConfig(path); ok {
			t.Fatal("accepted invalid report settings")
		}
	}
}

func TestReportSample(t *testing.T) {
	at := time.Unix(1700000100, 1234)
	calls := 0
	run := func(_ context.Context, bin string, args []string, read func(io.Reader) error) error {
		calls++
		switch bin {
		case "/usr/bin/systemctl":
			if strings.Join(args, " ") != "show --no-pager --property=ActiveState --property=NRestarts -- demo.service" {
				t.Fatal("unscoped command")
			}
			return read(strings.NewReader("ActiveState=active\nNRestarts=12\n"))
		case "/usr/bin/journalctl":
			if strings.Join(args, " ") != "--quiet --no-pager --unit=demo.service --priority=0..4 --output=json --output-fields=PRIORITY --since=@1700000070 --until=@1700000100" {
				t.Fatal("unscoped journal fields or time window")
			}
			return read(strings.NewReader(`{"PRIORITY":"4","__CURSOR":"should-not-appear"}
{"PRIORITY":"0"}
{"PRIORITY":"3","MESSAGE":"sensitive test value"}
`))
		}
		t.Fatal("unexpected command")
		return nil
	}
	s, err := sampleReport(context.Background(), "demo.service", at, run)
	if err != nil || calls != 2 || s.State != "active" || s.Restarts != 12 || s.Errors != 2 || s.Warnings != 1 || s.At.Nanosecond() != 0 || s.At.Location() != time.UTC {
		t.Fatal("invalid counters")
	}
	if _, err := sampleReport(context.Background(), "*.service", at, run); err == nil || calls != 2 {
		t.Fatal("invalid unit executed")
	}
	if s.priorities(strings.NewReader(`{"MESSAGE":"redact"}`)) == nil {
		t.Fatal("missing priority")
	}
	if s.properties(strings.NewReader("ActiveState=secret\nNRestarts=9999999\n")) != nil || s.State != "unknown" || s.Restarts != reportLimit {
		t.Fatal("unsupported state must be redacted")
	}
}

func TestReportNoRedirectAndWhitelistedPayload(t *testing.T) {
	cfg := reportConfig{"exit-one", "ara@exit-1.service", "https://control.example", strings.Repeat("12", 32)}
	s := reportCounters{At: time.Unix(1700000100, 0).UTC(), State: "active", Errors: 2, Warnings: 1, Restarts: 12}
	for _, tc := range []struct {
		status int
		code   string
	}{{202, ""}, {200, schema.CodeUnavailable}, {307, schema.CodeUnavailable}, {401, schema.CodeAuth}} {
		calls := 0
		rt := ingressTransport(func(req *http.Request) *http.Response {
			calls++
			if req.Method != "POST" || req.URL.String() != "https://control.example/api/v1/node-report" || req.Header.Get("Authorization") != "Bearer "+cfg.Token {
				t.Fatal("unexpected destination")
			}
			var sent map[string]any
			if json.NewDecoder(req.Body).Decode(&sent) != nil || len(sent) != 6 || sent["state"] != "active" || sent["node"] != "exit-one" || sent["errors"] != float64(2) || sent["warnings"] != float64(1) || sent["restarts"] != float64(12) || sent["at"] != s.At.Format(time.RFC3339) {
				t.Fatal("invalid payload")
			}
			r := ingressReply(tc.status, "raw log content must not leak")
			r.Header.Set("Location", "https://other.example/")
			return r
		})
		if postReport(context.Background(), cfg, s, rt) != tc.code || calls != 1 {
			t.Fatal("accepted redirect or wrong response")
		}
	}
}
