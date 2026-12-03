package strictjson

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestDecode(t *testing.T) {
	v, err := DecodeObject([]byte(`{"a":[1,"x",true,null,{"b":2.50}]}`))
	if err != nil {
		t.Fatal(err)
	}
	arr := v["a"].([]any)
	if n, ok := arr[0].(json.Number); !ok || n.String() != "1" {
		t.Fatalf("number kept as %T", arr[0])
	}
	if n := arr[4].(map[string]any)["b"].(json.Number); n.String() != "2.50" {
		t.Fatalf("number text changed: %s", n)
	}
}

func TestDecodeRejects(t *testing.T) {
	cases := map[string]string{
		"duplicate":        `{"a":1,"a":2}`,
		"nested duplicate": `{"a":{"b":1,"b":1}}`,
		"trailing":         `{} {}`,
		"trailing garbage": `{}x`,
		"truncated":        `{"a":`,
		"not object":       `[1]`,
		"too deep":         strings.Repeat("[", MaxDepth+2) + strings.Repeat("]", MaxDepth+2),
		"empty":            ``,
	}
	for name, in := range cases {
		if _, err := DecodeObject([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
