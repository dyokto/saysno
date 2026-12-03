// Package strictjson decodes JSON while rejecting input that the standard
// decoder would accept silently: duplicate object member names, trailing
// data, and documents nested deeper than a fixed limit.
//
// RFC 8259 §4 leaves the behaviour for duplicate names undefined, and
// RFC 7519 §4 says a JWT with duplicate claim names must be rejected or
// parsed with the last one winning. A tool that explains authorization
// decisions cannot guess which copy the cloud provider used, so it rejects
// them.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxDepth bounds the nesting of arrays and objects.
const MaxDepth = 64

// ErrInvalid is wrapped by every error this package returns.
var ErrInvalid = errors.New("invalid JSON")

// Decode parses b into a tree of map[string]any, []any, string,
// json.Number, bool and nil. Numbers are kept as json.Number so that
// identifiers such as repository_id keep their exact text.
func Decode(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing data after the top-level value", ErrInvalid)
	}
	return v, nil
}

// DecodeObject is Decode for documents whose top level must be an object.
func DecodeObject(b []byte) (map[string]any, error) {
	v, err := Decode(b)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: top-level value is not an object", ErrInvalid)
	}
	return m, nil
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("%w: nested deeper than %d", ErrInvalid, MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			return decodeObject(dec, depth)
		case '[':
			return decodeArray(dec, depth)
		default:
			return nil, fmt.Errorf("%w: unexpected %q", ErrInvalid, t)
		}
	default:
		return t, nil
	}
}

func decodeObject(dec *json.Decoder, depth int) (map[string]any, error) {
	m := make(map[string]any)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("%w: object key is not a string", ErrInvalid)
		}
		if _, dup := m[key]; dup {
			return nil, fmt.Errorf("%w: duplicate member %q", ErrInvalid, key)
		}
		v, err := decodeValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		m[key] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return m, nil
}

func decodeArray(dec *json.Decoder, depth int) ([]any, error) {
	a := []any{}
	for dec.More() {
		v, err := decodeValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return a, nil
}
