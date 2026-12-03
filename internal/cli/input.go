package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/dyokto/saysno/internal/awspolicy"
	"github.com/dyokto/saysno/internal/azurefic"
	"github.com/dyokto/saysno/internal/strictjson"
	"github.com/dyokto/saysno/internal/token"
)

// errUsage marks errors caused by how the command was called.
var errUsage = errors.New("usage")

func readLimited(r io.Reader, limit int64, what string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", what, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", what, limit)
	}
	return b, nil
}

func readFile(path string, limit int64, what string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", what, err)
	}
	defer func() { _ = f.Close() }()
	return readLimited(f, limit, what)
}

// readToken takes the token from, in order: a positional argument (a JWT,
// or a file that holds one), --token-file, or standard input.
func readToken(pos []string, tokenFile string, env Env) (string, error) {
	switch {
	case len(pos) > 1:
		return "", fmt.Errorf("%w: more than one TOKEN argument", errUsage)
	case len(pos) == 1 && tokenFile != "":
		return "", fmt.Errorf("%w: give the token as an argument or with --token-file, not both", errUsage)
	case len(pos) == 1:
		if fi, err := os.Stat(pos[0]); err == nil && fi.Mode().IsRegular() {
			b, err := readFile(pos[0], token.MaxBytes, "token file")
			return string(b), err
		}
		return pos[0], nil
	case tokenFile == "-":
		b, err := readLimited(env.Stdin, token.MaxBytes, "token on stdin")
		return string(b), err
	case tokenFile != "":
		b, err := readFile(tokenFile, token.MaxBytes, "token file")
		return string(b), err
	case env.StdinIsTTY:
		return "", fmt.Errorf("%w: no token given (pass TOKEN, --token-file, or pipe it on stdin)", errUsage)
	default:
		b, err := readLimited(env.Stdin, token.MaxBytes, "token on stdin")
		return string(b), err
	}
}

// policyKind is the detected type of a --policy document.
type policyKind string

const (
	kindAWS   policyKind = "aws"
	kindAzure policyKind = "azure"
)

func detectPolicy(b []byte, override string) (policyKind, error) {
	switch override {
	case "aws":
		return kindAWS, nil
	case "azure":
		return kindAzure, nil
	case "":
	default:
		return "", fmt.Errorf("%w: --type must be aws or azure", errUsage)
	}
	doc, err := strictjson.Decode(b)
	if err != nil {
		return "", fmt.Errorf("policy: %w", err)
	}
	if m, ok := doc.(map[string]any); ok && awspolicy.LooksLike(m) {
		return kindAWS, nil
	}
	if azurefic.LooksLike(doc) {
		return kindAzure, nil
	}
	return "", errors.New("policy: neither an AWS trust policy (Statement / Role.AssumeRolePolicyDocument) nor an Azure federated credential (issuer + audiences); pass --type")
}
