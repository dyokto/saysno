// Package cli implements the saysno command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Env is everything the command reads from or writes to the outside world,
// so that tests can run it without a process.
type Env struct {
	Stdin       io.Reader
	Stdout      io.Writer
	Stderr      io.Writer
	StdinIsTTY  bool
	StdoutIsTTY bool
	Getenv      func(string) string
	Now         func() time.Time
	HTTPClient  *http.Client
	Version     string
}

// Exit codes. check: 0 allowed, 1 denied, 2 cannot evaluate or usage error.
// reverse: 0 no high or critical finding, 1 at least one, 2 error.
// migrate: 0 nothing changes, 1 something breaks or widens, 2 something was
// not checked, or error.
const (
	ExitOK      = 0
	ExitDenied  = 1
	ExitTrouble = 2
)

const usage = `saysno: why did the cloud refuse this federated OIDC token?

Usage:
  saysno check   --policy FILE [flags] [TOKEN]
  saysno reverse --policy FILE [--issuer github|gitlab|URL] [--json]
  saysno migrate --repos FILE [--json] POLICY...
  saysno decode  [TOKEN]
  saysno version

TOKEN is a JWT or a file holding one. Without TOKEN or --token-file, the
token is read from standard input.

check flags:
  --policy FILE         AWS IAM role trust policy (document or get-role output)
                        or Azure federated identity credential(s)
  --type aws|azure      skip auto-detection of --policy
  --token-file FILE     read the token from FILE ("-" for stdin)
  --verify-jwks SRC     verify the signature with a JWKS from an https URL or file
                        (off by default; the output says so)
  --context KEY=VALUE   request-side AWS context key, e.g. aws:SourceIp (repeatable)
  --at RFC3339          evaluate exp/nbf at this time instead of now
  --json                print saysno.result/v1 JSON
  --no-color            no ANSI colour (also NO_COLOR=1; colour is only used on a terminal)

migrate lists what stops matching when repositories switch to immutable
subjects (repo:OWNER@ID/REPO@ID:...). FILE is the output of
"gh api orgs/ORG/repos --paginate". POLICY is a policy file, a directory of
.json files, or "-" for stdin; "aws iam list-roles" output works too.

Exit status (check): 0 allowed, 1 denied, 2 cannot evaluate or usage error.
Exit status (reverse): 0 no high or critical finding, 1 at least one, 2 error.
Exit status (migrate): 0 nothing changes, 1 something breaks or widens,
2 something was not checked, or error.
`

// Run executes the command line and returns the exit status.
func Run(ctx context.Context, args []string, env Env) int {
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, usage)
		return ExitTrouble
	}
	switch args[0] {
	case "check":
		return runCheck(ctx, args[1:], env)
	case "reverse":
		return runReverse(args[1:], env)
	case "migrate":
		return runMigrate(args[1:], env)
	case "decode":
		return runDecode(args[1:], env)
	case "version", "--version", "-version":
		fmt.Fprintf(env.Stdout, "saysno %s\n", env.Version)
		return ExitOK
	case "help", "-h", "--help", "-help":
		fmt.Fprint(env.Stdout, usage)
		return ExitOK
	default:
		fmt.Fprintf(env.Stderr, "saysno: unknown command %q\n\n%s", args[0], usage)
		return ExitTrouble
	}
}

// parseInterspersed lets flags follow positional arguments, which the flag
// package alone does not.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, fmt.Errorf("parse flags: %w", err)
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func newFlagSet(name string, env Env) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() { fmt.Fprint(env.Stderr, usage) }
	return fs
}

// multiFlag collects repeated --context KEY=VALUE flags.
type multiFlag map[string][]string

func (m multiFlag) String() string { return "" }

func (m multiFlag) Set(s string) error {
	k, v, ok := strings.Cut(s, "=")
	if !ok || k == "" {
		return errors.New("want KEY=VALUE")
	}
	m[k] = append(m[k], v)
	return nil
}

func useColor(env Env, noColor bool) bool {
	return env.StdoutIsTTY && !noColor && env.Getenv("NO_COLOR") == "" && env.Getenv("TERM") != "dumb"
}
