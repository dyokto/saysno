package ghsub

import "testing"

func TestParse(t *testing.T) {
	s, ok := Parse("repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/main")
	if !ok || s.Form != FormImmutable || s.Owner != "octo-org" || s.OwnerID != "1000001" || s.Repo != "deploy-app" || s.RepoID != "2000002" || s.Context != "ref:refs/heads/main" {
		t.Fatalf("%+v", s)
	}
	s, ok = Parse("repo:octo-org/deploy-app:environment:prod")
	if !ok || s.Form != FormName || s.Context != "environment:prod" {
		t.Fatalf("%+v", s)
	}
	for _, bad := range []string{"", "repo:", "repo:noslash", "project_path:a/b:ref:main", "repo:*:ref:refs/heads/main"} {
		if _, ok := Parse(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestRewrite(t *testing.T) {
	tok, _ := Parse("repo:octo-org@1/app@2:ref:refs/heads/main")
	cases := []struct{ in, want string }{
		{"repo:octo-org/app:ref:refs/heads/main", "repo:octo-org@1/app@2:ref:refs/heads/main"},
		{"repo:octo-org/*", "repo:octo-org@1/*"},
		{"repo:octo-org/app:*", "repo:octo-org@1/app@2:*"},
		{"repo:other/app:*", "repo:other/app@2:*"},
	}
	for _, c := range cases {
		got, ok := ToImmutable(c.in, tok)
		if !ok || got != c.want {
			t.Errorf("ToImmutable(%q) = %q %v, want %q", c.in, got, ok, c.want)
		}
	}
	if _, ok := ToImmutable("repo:octo-org@1/app@2:*", tok); ok {
		t.Error("rewrote an already immutable pattern")
	}
	if got, ok := ToName("repo:octo-org@1/app@2:ref:refs/heads/*"); !ok || got != "repo:octo-org/app:ref:refs/heads/*" {
		t.Errorf("ToName = %q %v", got, ok)
	}
}

func TestDescribe(t *testing.T) {
	cases := map[string]string{
		"*":                                     "any subject at all",
		"repo:octo-org/app:ref:refs/heads/main": "repository octo-org/app, branch main",
		"repo:octo-org/app:ref:refs/tags/v*":    "repository octo-org/app, tags matching \"v*\"",
		"repo:octo-org/app:environment:prod":    "repository octo-org/app, environment prod",
		"repo:octo-org/app:pull_request":        "repository octo-org/app, pull_request events",
		"repo:octo-org/*":                       "every repository of octo-org, any branch, tag, pull request or environment",
		"repo:octo-*/app:*":                     "repositories of ANY owner matching \"octo-*\", any branch, tag, pull request or environment",
		"repo:o@1/a@2:ref:refs/heads/main":      "repository o/a (pinned by ID), branch main",
	}
	for in, want := range cases {
		if got := Describe(in); got != want {
			t.Errorf("Describe(%q) = %q, want %q", in, got, want)
		}
	}
}
