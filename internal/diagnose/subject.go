// Package diagnose turns a failed subject comparison into likely fixes. It
// is shared by the AWS and Azure evaluators, which differ only in how a
// pattern is matched.
package diagnose

import (
	"fmt"
	"strings"

	"github.com/dyokto/saysno/internal/ghsub"
	"github.com/dyokto/saysno/internal/glob"
	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/token"
)

// MatchFunc reports whether a configured pattern accepts a subject, with the
// semantics of the operator that failed (exact or wildcard).
type MatchFunc func(pattern, subject string) bool

// Wildcard and Exact are the two matching semantics.
func Wildcard(p, s string) bool { return glob.Match(p, s) }

// Exact compares byte for byte.
func Exact(p, s string) bool { return p == s }

// maxPatterns bounds the hints for a long list of allowed subjects.
const maxPatterns = 5

// Subject explains why the token's sub does not match any of patterns.
func Subject(tok *token.Token, patterns []string, match MatchFunc) []report.Hint {
	sub := tok.Subject()
	var hints []report.Hint
	for i, p := range patterns {
		if i == maxPatterns {
			break
		}
		switch tok.Kind() {
		case token.KindGitHub:
			hints = append(hints, github(sub, p, match)...)
		case token.KindKubernetes:
			hints = append(hints, segments(sub, p, match, "Kubernetes service account subjects are system:serviceaccount:<namespace>:<name>")...)
		default:
			hints = append(hints, segments(sub, p, match, "")...)
		}
	}
	return hints
}

func github(sub, pattern string, match MatchFunc) []report.Hint {
	ts, ok := ghsub.Parse(sub)
	if !ok {
		return []report.Hint{{Kind: "subject_template", Message: fmt.Sprintf(
			"token sub %q is not in GitHub's default repo:OWNER/REPO:... form; the repository or organization uses a customised subject template (include_claim_keys). Write the pattern for that template.", sub)}}
	}
	var hints []report.Hint
	pf := ghsub.FormOf(pattern)
	switch {
	case ts.Form == ghsub.FormImmutable && pf == ghsub.FormName:
		h := report.Hint{Kind: "immutable_sub", Message: fmt.Sprintf(
			"The token's sub uses GitHub's immutable-ID form (repo:%s@%s/%s@%s:...), but the trust pattern %q uses the name form. "+
				"Repositories created, renamed or transferred after 2026-07-15 (or opted in) send the immutable form, so name-based patterns stop matching.",
			ts.Owner, ts.OwnerID, ts.Repo, ts.RepoID, pattern)}
		if cand, ok := ghsub.ToImmutable(pattern, ts); ok {
			h.Suggestion = cand
			if !match(cand, sub) {
				h.Message += " The rewritten pattern still does not match; see the other hints."
			}
		}
		hints = append(hints, h)
		pattern = h.Suggestion
		if pattern == "" {
			return hints
		}
	case ts.Form == ghsub.FormName && pf == ghsub.FormImmutable:
		h := report.Hint{Kind: "immutable_sub", Message: fmt.Sprintf(
			"The trust pattern %q uses GitHub's immutable-ID form, but this token's sub %q uses the name form: the repository has not switched to immutable subjects (it was created before 2026-07-15 and has not opted in, or it is on GitHub Enterprise Server). "+
				"Either turn on immutable subjects for the repository or organization, or accept the name form as well.", pattern, sub)}
		if cand, ok := ghsub.ToName(pattern); ok {
			h.Suggestion = cand
		}
		hints = append(hints, h)
		return hints
	}
	if match(pattern, sub) {
		return hints
	}
	pp, ok := ghsub.Parse(pattern)
	if !ok {
		return append(hints, segments(sub, pattern, match, "")...)
	}
	if !glob.Match(pp.Owner, ts.Owner) {
		hints = append(hints, nameHint("owner", pp.Owner, ts.Owner))
	}
	if !glob.Match(pp.Repo, ts.Repo) {
		hints = append(hints, nameHint("repository", pp.Repo, ts.Repo))
	}
	if pp.Form == ghsub.FormImmutable && ts.Form == ghsub.FormImmutable &&
		((pp.OwnerID != "" && !glob.Match(pp.OwnerID, ts.OwnerID)) || (pp.RepoID != "" && !glob.Match(pp.RepoID, ts.RepoID))) {
		hints = append(hints, report.Hint{Kind: "subject_id", Message: fmt.Sprintf(
			"The pattern pins owner/repository IDs %s/%s, the token has %s/%s. A repository that was deleted and re-created, or a name now owned by someone else, gets new IDs.",
			pp.OwnerID, pp.RepoID, ts.OwnerID, ts.RepoID)})
	}
	if pp.HasContext && !glob.Match(pp.Context, ts.Context) {
		hints = append(hints, contextHint(pp, ts))
	}
	return hints
}

func nameHint(what, want, got string) report.Hint {
	msg := fmt.Sprintf("The pattern expects %s %q, the token is from %q.", what, want, got)
	if strings.EqualFold(want, got) {
		msg += " They differ only in letter case, and the comparison is case-sensitive."
	}
	return report.Hint{Kind: "subject_" + what, Message: msg}
}

func contextHint(pp, ts ghsub.Subject) report.Hint {
	tk := ghsub.ContextKind(ts.Context)
	pk := ghsub.ContextKind(pp.Context)
	base := "repo:" + segment(pp.Owner, pp.OwnerID) + "/" + segment(pp.Repo, pp.RepoID) + ":"
	h := report.Hint{Kind: "subject_context"}
	switch {
	case tk == "environment" && pk != "environment":
		h.Message = fmt.Sprintf("The job runs in a GitHub environment, so the sub ends in %q instead of a ref; the pattern expects %q. "+
			"Allow the environment, or check the ref with a separate condition on the ref claim.", ts.Context, pp.Context)
		h.Suggestion = base + ts.Context
	case tk == "pull_request" && pk != "pull_request":
		h.Message = fmt.Sprintf("pull_request workflows get a sub ending in \":pull_request\", not the branch; the pattern expects %q. "+
			"Only allow pull_request if this role is safe for untrusted pull request code.", pp.Context)
		h.Suggestion = base + "pull_request"
	case tk != "" && pk != "" && tk != pk:
		h.Message = fmt.Sprintf("The token is for a %s (%q), the pattern only allows a %s (%q).", tk, ts.Context, pk, pp.Context)
	default:
		h.Message = fmt.Sprintf("The part after the repository differs: token %q, pattern %q.", ts.Context, pp.Context)
	}
	return h
}

func segment(name, id string) string {
	if id == "" {
		return name
	}
	return name + "@" + id
}

// segments compares colon-separated subjects segment by segment and points
// at the first difference.
func segments(sub, pattern string, match MatchFunc, note string) []report.Hint {
	if match(pattern, sub) {
		return nil
	}
	ps, ss := strings.Split(pattern, ":"), strings.Split(sub, ":")
	n := min(len(ps), len(ss))
	for i := range n {
		if !glob.Match(ps[i], ss[i]) && ps[i] != ss[i] {
			if strings.Contains(ps[i], "*") {
				break // a wildcard can span segments; a per-segment diff would mislead
			}
			msg := fmt.Sprintf("sub differs at segment %d: pattern %q, token %q.", i+1, ps[i], ss[i])
			if strings.EqualFold(ps[i], ss[i]) {
				msg += " They differ only in letter case, and the comparison is case-sensitive."
			}
			if note != "" {
				msg += " " + note + "."
			}
			return []report.Hint{{Kind: "subject", Message: msg}}
		}
	}
	msg := fmt.Sprintf("sub %q does not match %q.", sub, pattern)
	if note != "" {
		msg += " " + note + "."
	}
	return []report.Hint{{Kind: "subject", Message: msg}}
}
