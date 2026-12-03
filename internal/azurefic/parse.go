// Package azurefic evaluates a token against Microsoft Entra federated
// identity credentials (FICs), including flexible FICs with a
// claimsMatchingExpression.
//
// FIC resource (Microsoft Graph): https://learn.microsoft.com/en-us/graph/api/resources/federatedidentitycredential
// Workload identity federation: https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation
// Flexible FICs: https://learn.microsoft.com/en-us/entra/workload-id/workload-identities-flexible-federated-identity-credentials
package azurefic

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/dyokto/saysno/internal/strictjson"
)

// MaxBytes bounds the input document.
const MaxBytes = 1 << 20

// ErrCredential is wrapped by every parse error.
var ErrCredential = errors.New("invalid federated identity credential")

// Credential is one federated identity credential.
type Credential struct {
	Name      string
	Issuer    string
	Subject   string // exact subject; empty when Expr is set
	Audiences []string
	Expr      Expression // flexible FIC; nil when Subject is set
	ExprRaw   string
	ExprErr   error // the expression is present but cannot be evaluated
	Ignored   []string
}

// Parse reads the output of `az identity federated-credential show|list`,
// `az ad app federated-credential show|list`, a Microsoft Graph
// federatedIdentityCredential (or a collection with "value"), or an Azure
// Resource Manager resource with "properties". It returns every credential
// found; the token is allowed if any one of them matches.
func Parse(b []byte) ([]Credential, error) {
	if len(b) > MaxBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrCredential, MaxBytes)
	}
	doc, err := strictjson.Decode(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCredential, err)
	}
	var items []any
	switch v := doc.(type) {
	case []any:
		items = v
	case map[string]any:
		if list, ok := v["value"].([]any); ok {
			items = list
		} else {
			items = []any{v}
		}
	default:
		return nil, fmt.Errorf("%w: top level is neither an object nor an array", ErrCredential)
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("%w: no credentials in the document", ErrCredential)
	}
	out := make([]Credential, 0, len(items))
	for i, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: item %d is not an object", ErrCredential, i)
		}
		c, err := parseOne(m)
		if err != nil {
			return nil, fmt.Errorf("%w: item %d: %w", ErrCredential, i, err)
		}
		out = append(out, c)
	}
	return out, nil
}

// LooksLike reports whether a decoded document has the shape of a FIC.
func LooksLike(doc any) bool {
	switch v := doc.(type) {
	case []any:
		return len(v) > 0 && LooksLike(v[0])
	case map[string]any:
		if list, ok := v["value"].([]any); ok {
			return LooksLike(list)
		}
		if p, ok := v["properties"].(map[string]any); ok {
			return LooksLike(p)
		}
		_, iss := v["issuer"]
		_, aud := v["audiences"]
		return iss && aud
	}
	return false
}

// benign lists fields that Azure CLI, Graph and ARM return and that do not
// take part in matching.
func benign(k string) bool {
	switch k {
	case "id", "name", "type", "description", "resourceGroup", "systemData", "@odata.context", "@odata.type", "@odata.id", "etag":
		return true
	}
	return false
}

func parseOne(m map[string]any) (Credential, error) {
	var c Credential
	c.Name, _ = m["name"].(string)
	if p, ok := m["properties"].(map[string]any); ok {
		m = p
	}
	for k := range m {
		switch k {
		case "issuer", "subject", "audiences", "claimsMatchingExpression", "properties":
		default:
			if !benign(k) {
				c.Ignored = append(c.Ignored, k)
			}
		}
	}
	slices.Sort(c.Ignored)
	iss, ok := m["issuer"].(string)
	if !ok || iss == "" {
		return c, errors.New("no issuer")
	}
	c.Issuer = iss
	auds, ok := m["audiences"].([]any)
	if !ok || len(auds) == 0 {
		return c, errors.New("no audiences")
	}
	for _, a := range auds {
		s, ok := a.(string)
		if !ok {
			return c, errors.New("audiences has a non-string element")
		}
		c.Audiences = append(c.Audiences, s)
	}
	sub, hasSub := m["subject"].(string)
	if v, present := m["subject"]; present && v != nil && !hasSub {
		return c, errors.New("subject is not a string")
	}
	var exprObj map[string]any
	if v, present := m["claimsMatchingExpression"]; present && v != nil {
		exprObj, ok = v.(map[string]any)
		if !ok {
			return c, errors.New("claimsMatchingExpression is not an object")
		}
	}
	switch {
	case hasSub && sub != "" && exprObj != nil:
		return c, errors.New("both subject and claimsMatchingExpression are set; Entra requires exactly one")
	case exprObj != nil:
		val, ok := exprObj["value"].(string)
		if !ok {
			return c, errors.New("claimsMatchingExpression.value is not a string")
		}
		c.ExprRaw = val
		lv, ok := exprObj["languageVersion"].(json.Number)
		if !ok || lv.String() != "1" {
			c.ExprErr = fmt.Errorf("%w: languageVersion %v is not supported (only 1)", ErrExpression, exprObj["languageVersion"])
			return c, nil
		}
		c.Expr, c.ExprErr = ParseExpression(val)
	case hasSub && sub != "":
		c.Subject = sub
	default:
		return c, errors.New("neither subject nor claimsMatchingExpression is set")
	}
	return c, nil
}
