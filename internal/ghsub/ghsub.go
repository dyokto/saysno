// Package ghsub parses GitHub Actions OIDC subject claims and explains why a
// trust pattern does not match one.
//
// Default subject formats: https://docs.github.com/en/actions/reference/security/oidc
// Immutable subject format (repositories created, renamed or transferred
// after 2026-07-15, or opted in), which adds "@<id>" after the owner and the
// repository name:
// https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/
//
//	repo:octo-org/octo-repo:ref:refs/heads/main            (name form)
//	repo:octo-org@123456/octo-repo@456789:ref:refs/heads/main (immutable form)
package ghsub

import (
	"strings"

	"github.com/dyokto/saysno/internal/glob"
)

// Form is the shape of the repository part of a subject.
type Form string

// Subject forms.
const (
	FormName      Form = "name"
	FormImmutable Form = "immutable"
	FormOther     Form = "" // not a repo:... subject (customised template)
)

// Subject is a parsed "repo:OWNER/REPO:CONTEXT" subject.
type Subject struct {
	Owner, OwnerID string
	Repo, RepoID   string
	Context        string // everything after "repo:OWNER/REPO:"
	HasContext     bool
	Form           Form
}

// Parse splits a subject or a subject pattern. It does not validate
// GitHub's naming rules, so it also accepts patterns with wildcards.
func Parse(s string) (Subject, bool) {
	rest, ok := strings.CutPrefix(s, "repo:")
	if !ok {
		return Subject{}, false
	}
	ownerSeg, rest, ok := strings.Cut(rest, "/")
	if !ok || strings.Contains(ownerSeg, ":") {
		// No owner/repo split before the first ':', e.g. "repo:*:ref:...".
		return Subject{}, false
	}
	repoSeg, ctx, hasCtx := strings.Cut(rest, ":")
	sub := Subject{Context: ctx, HasContext: hasCtx}
	sub.Owner, sub.OwnerID, _ = strings.Cut(ownerSeg, "@")
	sub.Repo, sub.RepoID, _ = strings.Cut(repoSeg, "@")
	sub.Form = FormName
	if sub.OwnerID != "" || sub.RepoID != "" {
		sub.Form = FormImmutable
	}
	return sub, true
}

// FormOf classifies a subject (or pattern).
func FormOf(s string) Form {
	sub, ok := Parse(s)
	if !ok {
		return FormOther
	}
	return sub.Form
}

// ToImmutable rewrites a name-form pattern into the immutable form of the
// given token subject: an owner or repository segment that names the
// token's owner or repository exactly gets that "@id" appended. Wildcard
// segments are left as they are, since `*` also matches "name@id". ok is
// false if the pattern or the subject is not of the expected form.
func ToImmutable(pattern string, tok Subject) (string, bool) {
	p, ok := Parse(pattern)
	if !ok || p.Form != FormName || tok.Form != FormImmutable {
		return "", false
	}
	owner := p.Owner
	if owner == tok.Owner {
		owner += "@" + tok.OwnerID
	}
	repo := p.Repo
	if repo == tok.Repo {
		repo += "@" + tok.RepoID
	}
	out := join(owner, repo, p)
	return out, out != pattern
}

// ToName rewrites an immutable-form pattern into the name form by dropping
// the "@id" parts. A repository that has not switched to immutable subjects
// still sends the name form.
func ToName(pattern string) (string, bool) {
	p, ok := Parse(pattern)
	if !ok || p.Form != FormImmutable {
		return "", false
	}
	return join(p.Owner, p.Repo, p), true
}

func join(owner, repo string, p Subject) string {
	out := "repo:" + owner + "/" + repo
	if p.HasContext {
		out += ":" + p.Context
	}
	return out
}

// Describe says in words which workflow runs a subject pattern covers.
func Describe(pattern string) string {
	p, ok := Parse(pattern)
	if !ok {
		if glob.Compile(pattern).OnlyWildcards() {
			return "any subject at all"
		}
		return "subjects matching " + quote(pattern)
	}
	var b strings.Builder
	switch {
	case glob.Compile(p.Owner).HasWildcard():
		b.WriteString("repositories of ANY owner matching " + quote(p.Owner))
	case glob.Compile(p.Repo).OnlyWildcards():
		b.WriteString("every repository of " + p.Owner)
	case glob.Compile(p.Repo).HasWildcard():
		b.WriteString("repositories of " + p.Owner + " matching " + quote(p.Repo))
	default:
		b.WriteString("repository " + p.Owner + "/" + p.Repo)
	}
	if p.Form == FormImmutable {
		b.WriteString(" (pinned by ID)")
	}
	b.WriteString(", ")
	b.WriteString(describeContext(p))
	return b.String()
}

func describeContext(p Subject) string {
	ctx := p.Context
	g := glob.Compile(ctx)
	switch {
	case !p.HasContext && strings.HasSuffix(p.Repo, "*"):
		return "any branch, tag, pull request or environment"
	case !p.HasContext:
		return "no context (matches no default-format subject)"
	case g.OnlyWildcards():
		return "any branch, tag, pull request or environment"
	case ctx == "pull_request":
		return "pull_request events"
	}
	if b, ok := strings.CutPrefix(ctx, "ref:refs/heads/"); ok {
		if glob.Compile(b).HasWildcard() {
			return "branches matching " + quote(b)
		}
		return "branch " + b
	}
	if t, ok := strings.CutPrefix(ctx, "ref:refs/tags/"); ok {
		if glob.Compile(t).HasWildcard() {
			return "tags matching " + quote(t)
		}
		return "tag " + t
	}
	if e, ok := strings.CutPrefix(ctx, "environment:"); ok {
		if glob.Compile(e).HasWildcard() {
			return "environments matching " + quote(e)
		}
		return "environment " + e
	}
	if g.HasWildcard() {
		return "contexts matching " + quote(ctx)
	}
	return "context " + quote(ctx)
}

// ContextKind names the kind of context in a concrete subject.
func ContextKind(ctx string) string {
	switch {
	case strings.HasPrefix(ctx, "ref:refs/heads/"):
		return "branch"
	case strings.HasPrefix(ctx, "ref:refs/tags/"):
		return "tag"
	case strings.HasPrefix(ctx, "environment:"):
		return "environment"
	case ctx == "pull_request":
		return "pull_request"
	}
	return ""
}

func quote(s string) string { return "\"" + s + "\"" }
