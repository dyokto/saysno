package awspolicy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/dyokto/saysno/internal/report"
	"github.com/dyokto/saysno/internal/testjwt"
	"github.com/dyokto/saysno/internal/token"
)

const ghARN = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"

// stmt builds a policy with one GitHub Allow statement and the given
// Condition block (JSON).
func stmt(cond string) string {
	return fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":%q},"Action":"sts:AssumeRoleWithWebIdentity","Condition":%s}]}`, ghARN, cond)
}

func decode(t testing.TB, claims map[string]any) *token.Token {
	t.Helper()
	tok, err := token.Decode(testjwt.Sign(claims))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func eval(t *testing.T, policy string, claims map[string]any, extra map[string][]string) Evaluation {
	t.Helper()
	p, err := Parse([]byte(policy))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	tok := decode(t, claims)
	return Evaluate(p, tok, NewContext(tok, extra))
}

const (
	allow = report.Allowed
	deny  = report.Denied
	unk   = report.CannotEvaluate
)

func TestEvaluate(t *testing.T) {
	gh := testjwt.GitHub()
	name := testjwt.With(gh, "sub", "repo:octo-org/deploy-app:ref:refs/heads/main")
	k := "token.actions.githubusercontent.com:"
	cases := []struct {
		name   string
		policy string
		claims map[string]any
		extra  map[string][]string
		want   report.Verdict
	}{
		// StringEquals / StringNotEquals
		{"equals match", stmt(`{"StringEquals":{"` + k + `sub":"repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/main"}}`), gh, nil, allow},
		{"equals mismatch", stmt(`{"StringEquals":{"` + k + `sub":"repo:octo-org/deploy-app:ref:refs/heads/main"}}`), gh, nil, deny},
		{"equals is case-sensitive", stmt(`{"StringEquals":{"` + k + `repository_id":"2000002","` + k + `actor":"OctoCat"}}`), gh, nil, deny},
		{"equals treats * literally", stmt(`{"StringEquals":{"` + k + `sub":"repo:octo-org@1000001/deploy-app@2000002:*"}}`), gh, nil, deny},
		{"equals ignorecase", stmt(`{"StringEqualsIgnoreCase":{"` + k + `actor":"OctoCat"}}`), gh, nil, allow},
		{"not equals ignorecase excludes", stmt(`{"StringNotEqualsIgnoreCase":{"` + k + `actor":"OCTOCAT"}}`), gh, nil, deny},
		{"multiple values are OR", stmt(`{"StringEquals":{"` + k + `ref":["refs/heads/dev","refs/heads/main"]}}`), gh, nil, allow},
		{"multiple values none match", stmt(`{"StringEquals":{"` + k + `ref":["refs/heads/dev","refs/heads/prod"]}}`), gh, nil, deny},
		{"not equals multiple values are NOR (one matches)", stmt(`{"StringNotEquals":{"` + k + `ref":["refs/heads/dev","refs/heads/main"]}}`), gh, nil, deny},
		{"not equals multiple values are NOR (none match)", stmt(`{"StringNotEquals":{"` + k + `ref":["refs/heads/dev","refs/heads/prod"]}}`), gh, nil, allow},
		{"multiple keys are AND (one fails)", stmt(`{"StringEquals":{"` + k + `aud":"sts.amazonaws.com","` + k + `repository_id":"999"}}`), gh, nil, deny},
		{"multiple operators are AND (one fails)", stmt(`{"StringEquals":{"` + k + `aud":"sts.amazonaws.com"},"StringLike":{"` + k + `sub":"repo:other/*"}}`), gh, nil, deny},
		{"number value compared as string", stmt(`{"StringEquals":{"` + k + `repository_id":2000002}}`), gh, nil, allow},
		{"key names are case-insensitive", stmt(`{"StringEquals":{"Token.Actions.GithubUserContent.com:Repository_Id":"2000002"}}`), gh, nil, allow},

		// StringLike
		{"like star", stmt(`{"StringLike":{"` + k + `sub":"repo:octo-org@1000001/deploy-app@2000002:*"}}`), gh, nil, allow},
		{"like question mark", stmt(`{"StringLike":{"` + k + `ref":"refs/heads/mai?"}}`), gh, nil, allow},
		{"like question mark needs exactly one", stmt(`{"StringLike":{"` + k + `ref":"refs/heads/main?"}}`), gh, nil, deny},
		{"like is case-sensitive", stmt(`{"StringLike":{"` + k + `ref":"refs/heads/MAIN"}}`), gh, nil, deny},
		{"like without wildcard is exact", stmt(`{"StringLike":{"` + k + `ref":"refs/heads/ma"}}`), gh, nil, deny},
		{"like name pattern vs immutable sub", stmt(`{"StringLike":{"` + k + `sub":"repo:octo-org/deploy-app:*"}}`), gh, nil, deny},
		{"like name pattern vs name sub", stmt(`{"StringLike":{"` + k + `sub":"repo:octo-org/deploy-app:*"}}`), name, nil, allow},
		{"not like excludes", stmt(`{"StringNotLike":{"` + k + `sub":"*:pull_request"}}`), testjwt.With(gh, "sub", "repo:o@1/r@2:pull_request"), nil, deny},
		{"not like passes", stmt(`{"StringNotLike":{"` + k + `sub":"*:pull_request"}}`), gh, nil, allow},

		// Missing keys
		{"absent key positive is false", stmt(`{"StringEquals":{"` + k + `environment":"production"}}`), gh, nil, deny},
		{"absent key negated is true", stmt(`{"StringNotEquals":{"` + k + `environment":"production"}}`), gh, nil, allow},
		{"IfExists absent is true", stmt(`{"StringEqualsIfExists":{"` + k + `environment":"production"}}`), gh, nil, allow},
		{"IfExists present mismatch is false", stmt(`{"StringEqualsIfExists":{"` + k + `environment":"production"}}`), testjwt.With(gh, "environment", "staging"), nil, deny},
		{"IfExists present match", stmt(`{"StringLikeIfExists":{"` + k + `environment":"prod*"}}`), testjwt.With(gh, "environment", "production"), nil, allow},
		{"Null true on absent", stmt(`{"Null":{"` + k + `environment":"true"}}`), gh, nil, allow},
		{"Null true on present", stmt(`{"Null":{"` + k + `environment":"true"}}`), testjwt.With(gh, "environment", "x"), nil, deny},
		{"Null false on present", stmt(`{"Null":{"` + k + `repository_id":"false"}}`), gh, nil, allow},
		{"Null false on absent", stmt(`{"Null":{"` + k + `environment":false}}`), gh, nil, deny},
		{"Null bad value", stmt(`{"Null":{"` + k + `environment":"maybe"}}`), gh, nil, unk},

		// Set qualifiers
		{"ForAnyValue single-valued match", stmt(`{"ForAnyValue:StringLike":{"` + k + `sub":"repo:octo-org@1000001/*"}}`), gh, nil, allow},
		{"ForAnyValue absent is false", stmt(`{"ForAnyValue:StringEquals":{"` + k + `environment":"production"}}`), gh, nil, deny},
		{"ForAllValues absent is true", stmt(`{"ForAllValues:StringEquals":{"` + k + `environment":"production"}}`), gh, nil, allow},
		{"ForAllValues present mismatch", stmt(`{"ForAllValues:StringEquals":{"` + k + `environment":"production"}}`), testjwt.With(gh, "environment", "dev"), nil, deny},
		{"ForAnyValue IfExists absent", stmt(`{"ForAnyValue:StringEqualsIfExists":{"` + k + `environment":"production"}}`), gh, nil, allow},
		{"ForAnyValue NotEquals on single value", stmt(`{"ForAnyValue:StringNotEquals":{"` + k + `ref":"refs/heads/main"}}`), gh, nil, deny},
		{"unknown qualifier", stmt(`{"ForSomeValues:StringEquals":{"` + k + `ref":"refs/heads/main"}}`), gh, nil, unk},

		// Bool and unsupported operators
		{"Bool on string claim", stmt(`{"Bool":{"` + k + `actor":"true"}}`), testjwt.With(gh, "actor", "TRUE"), nil, allow},
		{"Bool false", stmt(`{"Bool":{"` + k + `actor":true}}`), gh, nil, deny},
		{"unsupported operator is cannot evaluate", stmt(`{"NumericLessThan":{"` + k + `repository_id":"3000000"}}`), gh, nil, unk},
		{"unsupported operator but another condition fails", stmt(`{"NumericLessThan":{"` + k + `repository_id":"3000000"},"StringEquals":{"` + k + `aud":"nope"}}`), gh, nil, deny},
		{"ArnLike unsupported", stmt(`{"ArnLike":{"aws:SourceArn":"arn:*"}}`), gh, nil, unk},

		// Unmapped and request-side keys
		{"unmapped GitHub claim positive", stmt(`{"StringEquals":{"` + k + `repository_owner":"octo-org"}}`), gh, nil, deny},
		{"unmapped GitHub claim negated is not trusted", stmt(`{"StringNotEquals":{"` + k + `repository_owner":"evil"}}`), gh, nil, unk},
		{"unmapped IfExists is not trusted", stmt(`{"StringEqualsIfExists":{"` + k + `event_name":"push"}}`), gh, nil, unk},
		{"other provider key", stmt(`{"StringEquals":{"gitlab.com:sub":"x"}}`), gh, nil, deny},
		{"request key unknown", stmt(`{"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}`), gh, nil, unk},
		{"request key string unknown", stmt(`{"StringEquals":{"sts:RoleSessionName":"deploy"}}`), gh, nil, unk},
		{"request key supplied", stmt(`{"StringEquals":{"sts:RoleSessionName":"deploy"}}`), gh, map[string][]string{"sts:RoleSessionName": {"deploy"}}, allow},
		{"context cannot override token keys", stmt(`{"StringEquals":{"` + k + `actor":"mallory"}}`), gh, map[string][]string{k + "actor": {"mallory"}}, deny},
		{"request key supplied mismatch", stmt(`{"StringEquals":{"sts:RoleSessionName":"deploy"}}`), gh, map[string][]string{"sts:RoleSessionName": {"x"}}, deny},

		// aud / azp / oaud mapping
		{"aud uses azp when present", stmt(`{"StringEquals":{"` + k + `aud":"client-x"}}`), testjwt.With(gh, "azp", "client-x"), nil, allow},
		{"aud ignores aud when azp present", stmt(`{"StringEquals":{"` + k + `aud":"sts.amazonaws.com"}}`), testjwt.With(gh, "azp", "client-x"), nil, deny},
		{"oaud is the aud claim", stmt(`{"StringEquals":{"` + k + `oaud":"sts.amazonaws.com"}}`), testjwt.With(gh, "azp", "client-x"), nil, allow},
		{"oaud ForAllValues with an unreadable aud", stmt(`{"ForAllValues:StringEquals":{"` + k + `oaud":"sts.amazonaws.com"}}`), testjwt.With(gh, "azp", "client-x", "aud", []any{"a", 1}), nil, unk},
		{"oaud IfExists with an unreadable aud", stmt(`{"StringEqualsIfExists":{"` + k + `oaud":"sts.amazonaws.com"}}`), testjwt.With(gh, "azp", "client-x", "aud", []any{"a", 1}), nil, unk},
		{"oaud with an empty aud array", stmt(`{"StringEquals":{"` + k + `oaud":"sts.amazonaws.com"}}`), testjwt.With(gh, "azp", "client-x", "aud", []any{}), nil, unk},
		{"aud array of one", stmt(`{"StringEquals":{"` + k + `aud":"sts.amazonaws.com"}}`), testjwt.With(gh, "aud", []any{"sts.amazonaws.com"}), nil, allow},
		{"aud several without azp", stmt(`{"StringEquals":{"` + k + `aud":"sts.amazonaws.com"}}`), testjwt.With(gh, "aud", []any{"a", "sts.amazonaws.com"}), nil, unk},
		{"aud missing", stmt(`{"StringEquals":{"` + k + `aud":"sts.amazonaws.com"}}`), testjwt.With(gh, "aud", nil), nil, deny},

		// Policy variables
		{"policy variable resolves", stmt(`{"StringLike":{"` + k + `sub":"repo:${` + k + `repository_owner_id}*"}}`), testjwt.With(gh, "sub", "repo:1000001x"), nil, allow},
		{"policy variable literal star", stmt(`{"StringLike":{"` + k + `actor":"octo${*}"}}`), testjwt.With(gh, "actor", "octo*"), nil, allow},
		{"policy variable literal star is not a wildcard", stmt(`{"StringLike":{"` + k + `actor":"octo${*}"}}`), gh, nil, deny},
		{"policy variable unresolvable", stmt(`{"StringEquals":{"` + k + `actor":"${aws:username}"}}`), gh, nil, unk},
		{"policy variable default unsupported", stmt(`{"StringEquals":{"` + k + `actor":"${aws:username, 'x'}"}}`), gh, nil, unk},
		{"policy variables off in 2008 version", strings.Replace(stmt(`{"StringEquals":{"`+k+`actor":"${x}"}}`), "2012-10-17", "2008-10-17", 1), testjwt.With(gh, "actor", "${x}"), nil, allow},

		// Principal and action
		{"wrong provider", strings.Replace(stmt(`{}`), "token.actions.githubusercontent.com", "gitlab.com", 1), gh, nil, deny},
		{"trailing slash provider", strings.Replace(stmt(`{}`), "githubusercontent.com\"", "githubusercontent.com/\"", 1), gh, nil, deny},
		{"principal star", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}}`, gh, nil, allow},
		{"principal AWS star unknown", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRoleWithWebIdentity"}}`, gh, nil, unk},
		{"principal AWS account", `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRoleWithWebIdentity"}}`, gh, nil, deny},
		{"GovCloud partition", strings.Replace(stmt(`{}`), "arn:aws:", "arn:aws-us-gov:", 1), gh, nil, allow},
		{"action AssumeRole only", strings.Replace(stmt(`{}`), "sts:AssumeRoleWithWebIdentity", "sts:AssumeRole", 1), gh, nil, deny},
		{"action wildcard", strings.Replace(stmt(`{}`), "sts:AssumeRoleWithWebIdentity", "sts:Assume*", 1), gh, nil, allow},
		{"action case-insensitive", strings.Replace(stmt(`{}`), "sts:AssumeRoleWithWebIdentity", "STS:assumerolewithwebidentity", 1), gh, nil, allow},
		{"NotAction excludes", `{"Statement":{"Effect":"Allow","Principal":{"Federated":"` + ghARN + `"},"NotAction":"sts:AssumeRoleWithWebIdentity"}}`, gh, nil, deny},
		{"NotAction other", `{"Statement":{"Effect":"Allow","Principal":{"Federated":"` + ghARN + `"},"NotAction":"sts:AssumeRole"}}`, gh, nil, allow},

		// Deny statements
		{"explicit deny wins", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:*"},{"Effect":"Deny","Principal":"*","Action":"sts:*"}]}`, gh, nil, deny},
		{"deny not applying", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:*"},{"Effect":"Deny","Principal":"*","Action":"sts:*","Condition":{"StringEquals":{"` + k + `actor":"mallory"}}}]}`, gh, nil, allow},
		{"deny uncertain", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:*"},{"Effect":"Deny","Principal":"*","Action":"sts:*","Condition":{"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}}]}`, gh, nil, unk},
		{"deny uncertain but no allow", `{"Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:*","Condition":{"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}}]}`, gh, nil, deny},
		{"deny only", `{"Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:*","Condition":{"StringEquals":{"` + k + `actor":"x"}}}]}`, gh, nil, deny},
		{"second allow matches", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:*","Condition":{"StringEquals":{"` + k + `actor":"x"}}},{"Effect":"Allow","Principal":"*","Action":"sts:*"}]}`, gh, nil, allow},

		// Session tags require sts:TagSession
		{"tags need TagSession", stmt(`{}`), testjwt.With(gh, SessionTagsClaim, map[string]any{"principal_tags": map[string]any{"team": []any{"a"}}}), nil, deny},
		{"tags with TagSession", strings.Replace(stmt(`{}`), `"sts:AssumeRoleWithWebIdentity"`, `["sts:AssumeRoleWithWebIdentity","sts:TagSession"]`, 1),
			testjwt.With(gh, SessionTagsClaim, map[string]any{"principal_tags": map[string]any{"team": []any{"a"}}}), nil, allow},

		// Multivalued amr
		{"amr ForAnyValue", stmt(`{"ForAnyValue:StringLike":{"` + k + `amr":"mfa"}}`), testjwt.With(gh, "amr", []any{"pwd", "mfa"}), nil, allow},
		{"amr ForAllValues mismatch", stmt(`{"ForAllValues:StringEquals":{"` + k + `amr":"mfa"}}`), testjwt.With(gh, "amr", []any{"pwd", "mfa"}), nil, deny},
		{"amr without qualifier", stmt(`{"StringEquals":{"` + k + `amr":"mfa"}}`), testjwt.With(gh, "amr", []any{"mfa"}), nil, unk},

		// Claims of odd shape
		{"object claim", stmt(`{"StringEquals":{"` + k + `actor":"x"}}`), testjwt.With(gh, "actor", map[string]any{"a": "b"}), nil, unk},
		{"bool claim", stmt(`{"StringEquals":{"` + k + `actor":"true"}}`), testjwt.With(gh, "actor", true), nil, allow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := eval(t, tc.policy, tc.claims, tc.extra)
			if ev.Verdict != tc.want {
				b, _ := json.MarshalIndent(ev.Groups, "", " ")
				t.Errorf("verdict %s (%s), want %s\n%s", ev.Verdict, ev.Reason, tc.want, b)
			}
		})
	}
}

func TestEvaluateOtherIssuers(t *testing.T) {
	eks := testjwt.Kubernetes()
	prov := "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
	pol := func(cond string) string {
		return fmt.Sprintf(`{"Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/%s"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":%s}}`, prov, cond)
	}
	cases := []struct {
		name   string
		policy string
		claims map[string]any
		want   report.Verdict
	}{
		{"eks match", pol(`{"StringEquals":{"` + prov + `:sub":"system:serviceaccount:payments:api","` + prov + `:aud":"sts.amazonaws.com"}}`), eks, allow},
		{"eks namespace typo", pol(`{"StringEquals":{"` + prov + `:sub":"system:serviceaccount:payment:api"}}`), eks, deny},
		{"GitHub-only key unmapped for EKS", pol(`{"StringEquals":{"` + prov + `:repository_id":"1"}}`), eks, deny},
		{"generic azp", `{"Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/login.example.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"login.example.com:aud":"client-a","login.example.com:email":"dev@example.com"}}}}`, testjwt.Generic(), allow},
		{"generic oaud is the first aud value", `{"Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/login.example.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"login.example.com:oaud":"client-a"}}}}`, testjwt.Generic(), allow},
		{"generic oaud is not the second aud value", `{"Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/login.example.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"login.example.com:oaud":"client-b"}}}}`, testjwt.Generic(), deny},
		{"generic oaud ForAnyValue sees only the first aud value", `{"Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/login.example.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"ForAnyValue:StringEquals":{"login.example.com:oaud":"client-b"}}}}`, testjwt.Generic(), deny},
		{"built-in provider name", `{"Statement":{"Effect":"Allow","Principal":{"Federated":"accounts.google.com"},"Action":"sts:AssumeRoleWithWebIdentity"}}`, testjwt.With(testjwt.Generic(), "iss", "https://accounts.google.com"), allow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if ev := eval(t, tc.policy, tc.claims, nil); ev.Verdict != tc.want {
				t.Errorf("verdict %s (%s), want %s", ev.Verdict, ev.Reason, tc.want)
			}
		})
	}
}

func TestHints(t *testing.T) {
	gh := testjwt.GitHub()
	k := "token.actions.githubusercontent.com:"
	cases := []struct {
		name     string
		policy   string
		claims   map[string]any
		kind     string
		suggests string
	}{
		{"immutable sub", stmt(`{"StringLike":{"` + k + `sub":"repo:octo-org/deploy-app:*"}}`), gh, "immutable_sub", "repo:octo-org@1000001/deploy-app@2000002:*"},
		{"name sub", stmt(`{"StringLike":{"` + k + `sub":"repo:octo-org@1000001/deploy-app@2000002:*"}}`),
			testjwt.With(gh, "sub", "repo:octo-org/deploy-app:ref:refs/heads/main"), "immutable_sub", "repo:octo-org/deploy-app:*"},
		{"environment", stmt(`{"StringEquals":{"` + k + `sub":"repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/main"}}`),
			testjwt.With(gh, "sub", "repo:octo-org@1000001/deploy-app@2000002:environment:prod"), "subject_context", "repo:octo-org@1000001/deploy-app@2000002:environment:prod"},
		{"pull request", stmt(`{"StringEquals":{"` + k + `sub":"repo:octo-org@1000001/deploy-app@2000002:ref:refs/heads/main"}}`),
			testjwt.With(gh, "sub", "repo:octo-org@1000001/deploy-app@2000002:pull_request"), "subject_context", ""},
		{"wrong repo", stmt(`{"StringLike":{"` + k + `sub":"repo:octo-org@1000001/other-app@2000002:*"}}`), gh, "subject_repository", ""},
		{"owner case", stmt(`{"StringLike":{"` + k + `sub":"repo:Octo-Org/deploy-app:*"}}`), testjwt.With(gh, "sub", "repo:octo-org/deploy-app:ref:refs/heads/main"), "subject_owner", ""},
		{"wildcard in equals", stmt(`{"StringEquals":{"` + k + `sub":"repo:octo-org@1000001/deploy-app@2000002:*"}}`), gh, "wildcard_in_equals", ""},
		{"audience", stmt(`{"StringEquals":{"` + k + `aud":"api://AzureADTokenExchange"}}`), gh, "audience", ""},
		{"unmapped", stmt(`{"StringEquals":{"` + k + `repository_owner":"octo-org"}}`), gh, "unmapped_key", k + "repository_owner_id"},
		{"missing environment", stmt(`{"StringEquals":{"` + k + `environment":"prod"}}`), gh, "missing_claim", ""},
		{"principal", strings.Replace(stmt(`{}`), "githubusercontent.com\"", "githubusercontent.com/\"", 1), gh, "principal", ""},
		{"action", strings.Replace(stmt(`{}`), "sts:AssumeRoleWithWebIdentity", "sts:AssumeRole", 1), gh, "action", ""},
		{"explicit deny", `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:*"},{"Effect":"Deny","Principal":"*","Action":"sts:*"}]}`, gh, "explicit_deny", ""},
		{"cannot evaluate", stmt(`{"DateGreaterThan":{"aws:CurrentTime":"2020-01-01T00:00:00Z"}}`), gh, "cannot_evaluate", ""},
		{"tag session", stmt(`{}`), testjwt.With(gh, SessionTagsClaim, map[string]any{}), "tag_session", ""},
		{"github id", stmt(`{"StringEquals":{"` + k + `repository_id":"1"}}`), gh, "github_id", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := eval(t, tc.policy, tc.claims, nil)
			for _, h := range ev.Hints {
				if h.Kind == tc.kind && (tc.suggests == "" || h.Suggestion == tc.suggests) {
					return
				}
			}
			t.Errorf("no %s hint (suggesting %q); got %+v", tc.kind, tc.suggests, ev.Hints)
		})
	}
}

func TestNoHintsWhenAllowed(t *testing.T) {
	ev := eval(t, stmt(`{}`), testjwt.GitHub(), nil)
	if ev.Verdict != allow || len(ev.Hints) != 0 {
		t.Fatalf("verdict %s hints %v", ev.Verdict, ev.Hints)
	}
}

func TestCircleCIProjectKey(t *testing.T) {
	const project = "oidc.circleci.com/project-id"
	for _, tc := range []struct {
		provider string
		mapped   bool
	}{
		{"oidc.circleci.com/org/12345", true},
		{"oidc.circleci.com/org/", false},
		{"oidc.circleci.com/org/12345/extra", false},
		{"login.example.com", false},
	} {
		claims := testjwt.With(testjwt.Generic(), "iss", "https://"+tc.provider)
		key := tc.provider + ":" + project
		if provKeyUnmapped(key, []string{tc.provider}) == tc.mapped {
			t.Errorf("reverse mapping for %s", key)
		}
		ctx := NewContext(decode(t, claims), nil)
		if tc.mapped && ctx.Lookup(key).State != Absent {
			t.Error("missing project should be absent")
		}
		claims[project] = "project-a"
		got := NewContext(decode(t, claims), nil).Lookup(key)
		if tc.mapped {
			if got.State != Present || len(got.Values) != 1 || got.Values[0] != "project-a" {
				t.Errorf("project: %+v", got)
			}
		} else if got.State != Unmapped {
			t.Errorf("%s: %+v", key, got)
		}
	}
}

func TestCircleCIProjectKeyEdges(t *testing.T) {
	const key = "oidc.circleci.com/org/12345:oidc.circleci.com/project-id"
	claims := testjwt.With(testjwt.Generic(), "iss", "https://oidc.circleci.com/org/12345")
	claims["oidc.circleci.com/project-id"] = map[string]any{"id": "project-a"}
	if got := NewContext(decode(t, claims), nil).Lookup(key); got.State != Unknown {
		t.Errorf("non-string project: %+v", got)
	}
	claims = testjwt.With(testjwt.Generic(), "iss", "oidc.circleci.com/org/12345")
	claims["oidc.circleci.com/project-id"] = "project-a"
	if got := NewContext(decode(t, claims), nil).Lookup(key); got.State != Unmapped {
		t.Errorf("issuer without https: %+v", got)
	}
}

func TestCheckAudience(t *testing.T) {
	several := []any{"client-a", "client-b"}
	for _, tc := range []struct {
		name    string
		aud     any
		azp     any
		applies bool
		want    report.Tri
	}{
		{"one aud", "client-a", nil, false, ""},
		{"array of one", []any{"client-a"}, nil, false, ""},
		{"no aud", nil, nil, false, ""},
		{"empty array", []any{}, nil, false, ""},
		{"several with azp", several, "client-a", true, report.Pass},
		{"several without azp", several, nil, true, report.Fail},
		{"several with an empty azp", several, "", true, report.Unknown},
		{"several with a non-string azp", several, []any{"client-a"}, true, report.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, ok := CheckAudience(decode(t, testjwt.With(testjwt.Generic(), "aud", tc.aud, "azp", tc.azp)))
			if ok != tc.applies || c.Status != tc.want {
				t.Errorf("applies %v status %q, want %v %q", ok, c.Status, tc.applies, tc.want)
			}
		})
	}
}

func TestNotCheckedNamesTheMatchedClaim(t *testing.T) {
	for _, tc := range []struct {
		name          string
		claims        map[string]any
		want, without string
	}{
		{"azp", testjwt.Generic(), `the azp claim "client-a"`, "client-b"},
		{"single aud", testjwt.GitHub(), `lists "sts.amazonaws.com"`, "azp"},
		{"unreadable azp", testjwt.With(testjwt.Generic(), "azp", []any{"client-a"}), "lists the token's azp", "client-"},
		{"several aud without azp", testjwt.With(testjwt.Generic(), "azp", nil), "exists in the role's account", "client-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := eval(t, stmt(`{}`), tc.claims, nil).NotChecked[0]
			if !strings.Contains(got, tc.want) || strings.Contains(got, tc.without) {
				t.Errorf("got %q, want it to contain %q and not %q", got, tc.want, tc.without)
			}
		})
	}
}
