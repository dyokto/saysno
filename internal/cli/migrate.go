package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/dyokto/saysno/internal/awspolicy"
	"github.com/dyokto/saysno/internal/azurefic"
	"github.com/dyokto/saysno/internal/migrate"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/strictjson"
)

// migrateSchema identifies the JSON output of `saysno migrate`.
const migrateSchema = "saysno.migrate/v1"

// maxListBytes bounds the repository list and the policy inputs of migrate,
// which can hold a whole organization or account.
const maxListBytes = 64 << 20

type migration struct {
	Schema       string            `json:"schema"`
	Version      string            `json:"saysno_version"`
	Repositories int               `json:"repositories"`
	Policies     int               `json:"policies"`
	GitHub       int               `json:"github_policies"`
	Findings     []migrate.Finding `json:"findings"`
}

func (m *migration) count(es ...migrate.Effect) int {
	n := 0
	for _, f := range m.Findings {
		for _, e := range es {
			if f.Effect == e {
				n++
			}
		}
	}
	return n
}

func runMigrate(args []string, env Env) int {
	var reposFile string
	var asJSON, noColor bool
	flags := newFlagSet("migrate", env)
	flags.StringVar(&reposFile, "repos", "", "")
	flags.BoolVar(&asJSON, "json", false, "")
	flags.BoolVar(&noColor, "no-color", false, "")
	paths, err := parseInterspersed(flags, args)
	if err != nil {
		return ExitTrouble
	}
	fail := func(err error) int {
		fmt.Fprintf(env.Stderr, "saysno: %v\n", err)
		return ExitTrouble
	}
	if reposFile == "" || len(paths) == 0 {
		return fail(errors.New("migrate takes --repos FILE and at least one POLICY file or directory"))
	}
	b, err := readFile(reposFile, maxListBytes, "repository list")
	if err != nil {
		return fail(err)
	}
	repos, err := parseRepos(b)
	if err != nil {
		return fail(fmt.Errorf("repository list: %w", err))
	}
	m := &migration{Schema: migrateSchema, Version: env.Version, Repositories: len(repos), Findings: []migrate.Finding{}}
	for _, p := range paths {
		if err := m.path(p, repos, env); err != nil {
			return fail(err)
		}
	}
	if m.Policies == 0 {
		return fail(errors.New("no policy found"))
	}
	if asJSON {
		if err := report.WriteJSON(env.Stdout, m); err != nil {
			return fail(err)
		}
	} else {
		writeMigration(env.Stdout, m, report.Style{Color: useColor(env, noColor)})
	}
	switch {
	case m.count(migrate.Breaks, migrate.Widens) > 0:
		return ExitDenied
	case len(m.Findings) > 0:
		return ExitTrouble
	}
	return ExitOK
}

// path reads one argument: a file, "-" for standard input, or a directory
// whose .json files are all policies.
func (m *migration) path(p string, repos []migrate.Repo, env Env) error {
	if p == "-" {
		b, err := readLimited(env.Stdin, maxListBytes, "policy on stdin")
		if err != nil {
			return err
		}
		m.document("stdin", b, repos)
		return nil
	}
	fi, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("open policy: %w", err)
	}
	file := func(p string) error {
		b, err := readFile(p, maxListBytes, "policy")
		if err != nil {
			return err
		}
		m.document(filepath.ToSlash(p), b, repos)
		return nil
	}
	if !fi.IsDir() {
		return file(p)
	}
	err = filepath.WalkDir(p, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".json" {
			return err
		}
		return file(p)
	})
	if err != nil {
		return fmt.Errorf("read policies: %w", err)
	}
	return nil
}

// document compares one policy, or every role in `aws iam list-roles` output.
func (m *migration) document(source string, b []byte, repos []migrate.Repo) {
	doc, err := strictjson.Decode(b)
	if err != nil {
		m.policy(source, nil, err, repos)
		return
	}
	if o, ok := doc.(map[string]any); ok {
		if roles, ok := o["Roles"].([]any); ok {
			for i, r := range roles {
				role, _ := r.(map[string]any)
				name, _ := role["RoleName"].(string)
				if name == "" {
					name = fmt.Sprintf("Roles[%d]", i)
				}
				// The role came out of a JSON decoder, so it encodes.
				rb, _ := json.Marshal(map[string]any{"Role": r})
				rules, err := awsRules(rb)
				m.policy(source+" "+name, rules, err, repos)
			}
			return
		}
	}
	kind, err := detectPolicy(b, "")
	if err != nil {
		m.policy(source, nil, err, repos)
		return
	}
	var rules []migrate.Rule
	if kind == kindAWS {
		rules, err = awsRules(b)
	} else {
		var creds []azurefic.Credential
		creds, err = azurefic.Parse(b)
		rules = azurefic.MigrationRules(creds)
	}
	m.policy(source, rules, err, repos)
}

func awsRules(b []byte) ([]migrate.Rule, error) {
	p, err := awspolicy.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	return awspolicy.MigrationRules(p), nil
}

func (m *migration) policy(source string, rules []migrate.Rule, err error, repos []migrate.Repo) {
	m.Policies++
	if err != nil {
		m.Findings = append(m.Findings, migrate.Finding{Source: source, Effect: migrate.CannotEvaluate, Repositories: []string{}, Note: err.Error()})
		return
	}
	if len(rules) > 0 {
		m.GitHub++
	}
	for _, f := range migrate.Compare(rules, repos) {
		f.Source = source
		m.Findings = append(m.Findings, f)
	}
}

// parseRepos reads repositories as the GitHub REST API returns them: an array
// of objects with full_name, id and owner.id, one such object, or an array of
// arrays (`gh api --paginate --slurp`).
func parseRepos(b []byte) ([]migrate.Repo, error) {
	doc, err := strictjson.Decode(b)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	var out []migrate.Repo
	var walk func(v any) error
	walk = func(v any) error {
		if list, ok := v.([]any); ok {
			for _, e := range list {
				if err := walk(e); err != nil {
					return err
				}
			}
			return nil
		}
		o, _ := v.(map[string]any)
		full, _ := o["full_name"].(string)
		owner, name, ok := strings.Cut(full, "/")
		ownerObj, _ := o["owner"].(map[string]any)
		id, idOK := o["id"].(json.Number)
		ownerID, ownerOK := ownerObj["id"].(json.Number)
		if !ok || owner == "" || name == "" || strings.Contains(name, "/") || !idOK || !ownerOK {
			return fmt.Errorf("entry %d has no full_name, id and owner.id; use the output of `gh api orgs/ORG/repos --paginate`", len(out))
		}
		out = append(out, migrate.Repo{Owner: owner, OwnerID: ownerID.String(), Name: name, ID: id.String()})
		return nil
	}
	if err := walk(doc); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("empty")
	}
	return out, nil
}

// maxShownRepos bounds the repositories named per finding in the text output;
// --json has all of them.
const maxShownRepos = 5

func writeMigration(w io.Writer, m *migration, s report.Style) {
	fmt.Fprintf(w, "%d repositories, %d policies, %d with GitHub Actions subjects\n", m.Repositories, m.Policies, m.GitHub)
	source := ""
	for _, f := range m.Findings {
		if f.Source != source {
			source = f.Source
			fmt.Fprintf(w, "\n%s\n", s.Bold(source))
		}
		label := map[migrate.Effect]string{
			migrate.Breaks: s.Red("BREAKS"), migrate.Widens: s.Red("WIDENS"),
			migrate.NotListed: s.Yellow("NOT LISTED"), migrate.CannotEvaluate: s.Yellow("UNKNOWN"),
		}[f.Effect]
		fmt.Fprintf(w, "  %s  %s\n", label, strings.TrimSpace(f.Rule+" "+f.Operator))
		if f.Pattern != "" {
			fmt.Fprintf(w, "    has   %s\n", f.Pattern)
		}
		if f.Suggestion != "" {
			fmt.Fprintf(w, "    add   %s\n", f.Suggestion)
		}
		if n := len(f.Repositories); n > maxShownRepos {
			fmt.Fprintf(w, "    for   %s and %d more\n", strings.Join(f.Repositories[:maxShownRepos], ", "), n-maxShownRepos)
		} else if n > 0 {
			fmt.Fprintf(w, "    for   %s\n", strings.Join(f.Repositories, ", "))
		}
		if f.Note != "" {
			fmt.Fprintf(w, "    %s\n", s.Dim(f.Note))
		}
	}
	fmt.Fprintf(w, "\n%d break, %d widen, %d not checked\n", m.count(migrate.Breaks), m.count(migrate.Widens),
		m.count(migrate.NotListed, migrate.CannotEvaluate))
}
