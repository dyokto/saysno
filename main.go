// Command saysno explains why a cloud provider refused a federated OIDC
// token: it evaluates the token against an AWS IAM role trust policy or
// Microsoft Entra federated identity credentials and reports every check.
package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"time"

	"github.com/dyokto/saysno/internal/cli"
)

// version is set at link time by goreleaser (-X main.version=...).
var version = ""

// buildVersion prefers the linked version, then the module version that
// `go install module@version` records, without its leading v so both forms
// print the same.
func buildVersion(linked string, info *debug.BuildInfo) string {
	if linked != "" {
		return linked
	}
	if info == nil || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return "dev"
	}
	return strings.TrimPrefix(info.Main.Version, "v")
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	info, _ := debug.ReadBuildInfo()
	code := cli.Run(ctx, os.Args[1:], cli.Env{
		Stdin:       os.Stdin,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		StdinIsTTY:  isTerminal(os.Stdin),
		StdoutIsTTY: isTerminal(os.Stdout),
		Getenv:      os.Getenv,
		Now:         time.Now,
		HTTPClient:  &http.Client{Timeout: 15 * time.Second},
		Version:     buildVersion(version, info),
	})
	stop()
	os.Exit(code)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
