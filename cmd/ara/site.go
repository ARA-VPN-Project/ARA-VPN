package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"aravpn/core/schema"
	"aravpn/internal/exitsite"
	"aravpn/internal/i18n"
)

func cmdSite(g *globals, tail []string, lang i18n.Lang) int {
	bad := func(code, detail string) int {
		return fail(g, lang, code, "error."+code, map[string]any{"detail": detail}, nil)
	}
	usage := func() int {
		return bad(schema.CodeValidation, "ara site check|serve --config FILE | preview --config FILE --output HTML")
	}
	if len(tail) == 0 {
		return usage()
	}
	fs := flag.NewFlagSet("site", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := ingressOption(fs, "config", "")
	var output *string
	switch tail[0] {
	case "check", "serve":
	case "preview":
		output = ingressOption(fs, "output", "")
	default:
		return usage()
	}
	if fs.Parse(tail[1:]) != nil || fs.NArg() != 0 || *file == "" || (output != nil && *output == "") {
		return usage()
	}
	cfg, err := exitsite.Load(*file)
	if err != nil {
		return bad(schema.CodeValidation, "--config")
	}
	result := map[string]any{"enabled": cfg.Enabled}
	switch tail[0] {
	case "preview":
		body := cfg.Preview(string(lang))
		if len(body) == 0 {
			return bad(schema.CodeUnavailable, "HTML")
		}
		f, err := os.OpenFile(*output, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return bad(schema.CodeValidation, "--output")
		}
		_, err = f.Write(body)
		if e := f.Close(); err != nil || e != nil {
			return bad(schema.CodeUnavailable, "--output")
		}
		result["lang"] = lang
	case "check":
		pair, err := cfg.Certificate()
		if err != nil {
			return bad(schema.CodeCertInvalid, "cert_file / key_file / server_name")
		}
		result["expires"] = pair.Leaf.NotAfter.UTC().Format(time.RFC3339)
		result["listen"] = cfg.Listen
		result["server_name"] = cfg.ServerName
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		err := cfg.Serve(ctx)
		switch {
		case errors.Is(err, exitsite.ErrDisabled):
			return bad(schema.CodeValidation, "enabled=false")
		case errors.Is(err, exitsite.ErrCert):
			return bad(schema.CodeCertInvalid, "cert_file / key_file / server_name")
		case errors.Is(err, syscall.EADDRINUSE):
			return bad(schema.CodePortConflict, cfg.Listen)
		case err != nil:
			return bad(schema.CodeUnavailable, cfg.Listen)
		}
		result["state"] = "stopped"
	}
	if g.json {
		return okJSON(g, result)
	}
	fmt.Println(i18n.T(lang, "site."+tail[0], result))
	return schema.ExitOK
}
