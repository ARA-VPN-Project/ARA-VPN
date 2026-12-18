package main

// Exit telemetry is a separate, one-shot operation. It neither opens an
// operator database nor accepts command lines or log fields from control.
import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"aravpn/core/schema"
	"aravpn/internal/i18n"
	"aravpn/internal/service"
)

const reportLimit = 1000000

var (
	reportNode    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`)
	reportUnit    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,117}\.service$`)
	reportToken   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reportInvalid = errors.New("INVALID_REPORT")
)

type reportConfig struct {
	Node   string `json:"node"`
	Unit   string `json:"unit"`
	Origin string `json:"control_url"`
	Token  string `json:"token"`
}
type reportCounters struct {
	At       time.Time `json:"at"`
	State    string    `json:"state"`
	Errors   int       `json:"errors"`
	Warnings int       `json:"warnings"`
	Restarts int       `json:"restarts"`
}

func loadReportConfig(path string) (reportConfig, bool) {
	var c reportConfig
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return c, false
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return c, false
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Mode().Perm() != 0600 || opened.Size() > 4096 {
		return c, false
	}
	stat, ok := opened.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 && int(stat.Uid) != os.Geteuid() {
		return c, false
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return c, false
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&c) != nil || decoder.Decode(new(any)) != io.EOF || !reportNode.MatchString(c.Node) || !reportUnit.MatchString(c.Unit) || !reportToken.MatchString(c.Token) {
		return reportConfig{}, false
	}
	u, err := url.Parse(c.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawPath != "" || u.Path != "" && u.Path != "/" || strings.ContainsAny(c.Origin, "?#") {
		return reportConfig{}, false
	}
	if port := u.Port(); port != "" {
		p, e := strconv.ParseUint(port, 10, 16)
		if e != nil || p == 0 {
			return reportConfig{}, false
		}
	}
	c.Origin = strings.TrimSuffix(c.Origin, "/")
	return c, true
}

type reportCommand func(context.Context, string, []string, func(io.Reader) error) error

func runReportCommand(ctx context.Context, bin string, args []string, read func(io.Reader) error) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"LC_ALL=C", "SYSTEMD_COLORS=0"}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return reportInvalid
	}
	if cmd.Start() != nil {
		out.Close()
		return reportInvalid
	}
	err = read(out)
	out.Close()
	if cmd.Wait() != nil || err != nil {
		return reportInvalid
	}
	return nil
}

func (s *reportCounters) properties(r io.Reader) error {
	lines := bufio.NewScanner(r)
	haveState, haveRestarts := false, false
	for lines.Scan() {
		k, v, ok := strings.Cut(lines.Text(), "=")
		if !ok {
			return reportInvalid
		}
		switch k {
		case "ActiveState":
			haveState = true
			switch v {
			case "active", "failed", "inactive", "activating":
				s.State = v
			default:
				s.State = "unknown"
			}
		case "NRestarts":
			count, err := strconv.ParseUint(v, 10, 63)
			if err != nil {
				return reportInvalid
			}
			s.Restarts = int(min(count, reportLimit))
			haveRestarts = true
		default:
			return reportInvalid
		}
	}
	if !haveState || !haveRestarts || lines.Err() != nil {
		return reportInvalid
	}
	return nil
}

func (s *reportCounters) priorities(r io.Reader) error {
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		var row struct {
			Priority string `json:"PRIORITY"`
		}
		if json.Unmarshal(lines.Bytes(), &row) != nil {
			return reportInvalid
		}
		switch row.Priority {
		case "0", "1", "2", "3":
			s.Errors = min(s.Errors+1, reportLimit)
		case "4":
			s.Warnings = min(s.Warnings+1, reportLimit)
		default:
			return reportInvalid
		}
	}
	return lines.Err()
}

func sampleReport(ctx context.Context, unit string, at time.Time, run reportCommand) (reportCounters, error) {
	s := reportCounters{At: at.UTC().Truncate(time.Second)}
	if !reportUnit.MatchString(unit) {
		return s, reportInvalid
	}
	show := []string{"show", "--no-pager", "--property=ActiveState", "--property=NRestarts", "--", unit}
	if err := run(ctx, "/usr/bin/systemctl", show, s.properties); err != nil {
		return s, reportInvalid
	}
	// journalctl always includes its own cursor/time metadata in JSON mode.
	// Request only PRIORITY, discard metadata immediately and never request MESSAGE.
	args := []string{"--quiet", "--no-pager", "--unit=" + unit, "--priority=0..4", "--output=json", "--output-fields=PRIORITY", "--since=@" + strconv.FormatInt(s.At.Unix()-30, 10), "--until=@" + strconv.FormatInt(s.At.Unix(), 10)}
	if err := run(ctx, "/usr/bin/journalctl", args, s.priorities); err != nil {
		return s, reportInvalid
	}
	return s, nil
}

func postReport(ctx context.Context, c reportConfig, s reportCounters, transport http.RoundTripper) string {
	body, err := json.Marshal(struct {
		Node string `json:"node"`
		reportCounters
	}{c.Node, s})
	if err != nil {
		return schema.CodeValidation
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Origin+"/api/v1/node-report", bytes.NewReader(body))
	if err != nil || req.URL.Scheme != "https" {
		return schema.CodeValidation
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	client := service.FollowHTTPClient(8 * time.Second)
	if transport == nil {
		transport = &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 8192, TLSHandshakeTimeout: 5 * time.Second, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	}
	client.Transport = transport
	resp, err := client.Do(req)
	if err != nil {
		return schema.CodeUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusAccepted:
		return ""
	case http.StatusUnauthorized, http.StatusForbidden:
		return schema.CodeAuth
	case http.StatusConflict:
		return schema.CodeConflict
	default:
		return schema.CodeUnavailable
	}
}

func cmdReportSend(g *globals, args []string, lang i18n.Lang) int {
	bad := func(code, detail string) int {
		return fail(g, lang, code, "error."+code, map[string]any{"detail": detail}, nil)
	}
	fs := flag.NewFlagSet("report send", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := ingressOption(fs, "config", "")
	dryRun := fs.Bool("dry-run", false, "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *file == "" {
		return bad(schema.CodeValidation, "ara report send --config FILE [--dry-run]")
	}
	c, ok := loadReportConfig(*file)
	if !ok {
		return bad(schema.CodeValidation, "--config (0600, HTTPS)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	s, err := sampleReport(ctx, c.Unit, time.Now(), runReportCommand)
	if err != nil {
		return bad(schema.CodeUnavailable, "systemctl / journalctl")
	}
	if !*dryRun {
		if code := postReport(ctx, c, s, nil); code != "" {
			return bad(code, "node-report")
		}
	}
	if g.json {
		return okJSON(g, struct {
			Sent bool `json:"sent"`
			reportCounters
		}{!*dryRun, s})
	}
	fmt.Println(i18n.T(lang, "report.sample", map[string]any{"sent": !*dryRun, "state": s.State, "errors": s.Errors, "warnings": s.Warnings, "restarts": s.Restarts}))
	return schema.ExitOK
}
