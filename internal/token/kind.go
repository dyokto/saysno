package token

import (
	"net/url"
	"strings"
)

// Kind names the issuer family a token comes from.
type Kind string

// Issuer families.
const (
	// KindGitHub is a GitHub Actions OIDC token.
	// https://docs.github.com/en/actions/reference/security/oidc
	KindGitHub Kind = "github-actions"
	// KindGitLab is a GitLab CI/CD ID token (id_tokens keyword).
	// https://docs.gitlab.com/ci/secrets/id_token_authentication/
	KindGitLab Kind = "gitlab"
	// KindKubernetes is a projected service account token.
	// KEP-1205 (bound service account tokens):
	// https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/1205-bound-service-account-tokens
	KindKubernetes Kind = "kubernetes"
	// KindGeneric is any other OIDC ID token (OpenID Connect Core 1.0 §2).
	KindGeneric Kind = "oidc"
)

// GitHubIssuer is the issuer of GitHub Actions tokens on github.com.
const GitHubIssuer = "https://token.actions.githubusercontent.com"

// Kind classifies the token by its issuer and claims.
func (t *Token) Kind() Kind {
	iss := t.Issuer()
	if host := IssuerHost(iss); host == "token.actions.githubusercontent.com" ||
		(strings.HasPrefix(host, "token.actions.") && strings.HasSuffix(host, ".ghe.com")) {
		return KindGitHub
	}
	if _, ok := t.Claims["kubernetes.io"].(map[string]any); ok {
		return KindKubernetes
	}
	_, hasProject := t.Claims["project_path"].(string)
	_, hasNS := t.Claims["namespace_id"]
	if hasProject && hasNS && strings.HasPrefix(t.Subject(), "project_path:") {
		return KindGitLab
	}
	return KindGeneric
}

// IssuerHost returns the host of an https issuer URL, lowercased, or "".
func IssuerHost(iss string) string {
	u, err := url.Parse(iss)
	if err != nil || u.Scheme != "https" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// ProviderName is the issuer with its "https://" scheme removed. AWS names
// an IAM OIDC provider, its ARN, and its condition keys after this value.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html
func ProviderName(iss string) string {
	return strings.TrimPrefix(iss, "https://")
}

// KubernetesInfo is the "kubernetes.io" claim of a projected service
// account token (KEP-1205).
type KubernetesInfo struct {
	Namespace      string
	ServiceAccount string
	Pod            string
}

// Kubernetes returns the "kubernetes.io" claim fields, if present.
func (t *Token) Kubernetes() (KubernetesInfo, bool) {
	k, ok := t.Claims["kubernetes.io"].(map[string]any)
	if !ok {
		return KubernetesInfo{}, false
	}
	var info KubernetesInfo
	info.Namespace, _ = k["namespace"].(string)
	if sa, ok := k["serviceaccount"].(map[string]any); ok {
		info.ServiceAccount, _ = sa["name"].(string)
	}
	if pod, ok := k["pod"].(map[string]any); ok {
		info.Pod, _ = pod["name"].(string)
	}
	return info, true
}

// Highlights lists the claims worth showing for each kind, in display order.
func (k Kind) Highlights() []string {
	switch k {
	case KindGitHub:
		return []string{"repository", "repository_id", "repository_owner", "repository_owner_id",
			"ref", "ref_type", "environment", "event_name", "job_workflow_ref", "workflow_ref", "actor", "actor_id"}
	case KindGitLab:
		return []string{"project_path", "project_id", "namespace_path", "namespace_id",
			"ref", "ref_type", "ref_protected", "environment", "pipeline_source", "user_login"}
	case KindKubernetes:
		return nil
	default:
		return []string{"azp", "email", "amr"}
	}
}
