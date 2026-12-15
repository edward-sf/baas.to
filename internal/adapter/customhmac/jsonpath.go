// Package customhmac implements the built-in Generic Custom HMAC ProviderAdapter
// with configurable HMAC-SHA256/SHA512 verification (hex/base64, optional timestamp
// replay protection) and declarative zero-float JSONPath normalization.
package customhmac

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// MaxJSONPathLength bounds JSONPath expressions stored in sources.config.
	MaxJSONPathLength = 256
	// MaxJSONPathDepth bounds segment nesting depth to prevent pathological configs.
	MaxJSONPathDepth = 16
	// MaxJSONPathArrayIndex bounds array element lookup indices.
	MaxJSONPathArrayIndex = 1024
)

type pathSegmentKind uint8

const (
	segmentKey pathSegmentKind = iota + 1
	segmentIndex
)

type pathSegment struct {
	kind  pathSegmentKind
	key   string
	index int
}

// JSONPath is a validated, compiled single-node JSONPath expression (strict RFC 9535 subset).
// Supported syntax:
//   - Root `$` followed by 1..16 deterministic segments (starting with an object property)
//   - Dot property access: `.field_name` (`[A-Za-z0-9_-]+`)
//   - Quoted bracket property access: `['field.name']` or `["field name"]`
//   - Bounded non-negative array index: `[0]`..`[1024]`
//
// Wildcards (`*`), recursive descent (`..`), slices (`:`), and filter scripts (`?()`)
// are intentionally rejected at config validation time so financial mappings are always
// unambiguous and O(depth).
type JSONPath struct {
	raw      string
	segments []pathSegment
}

// String returns the original JSONPath expression.
func (p JSONPath) String() string {
	return p.raw
}

// IsZero reports whether the JSONPath is uninitialized/empty.
func (p JSONPath) IsZero() bool {
	return len(p.segments) == 0
}

// ParseJSONPath parses and validates a single-node JSONPath expression against a root JSON object.
func ParseJSONPath(expr string) (JSONPath, error) {
	if expr == "" {
		return JSONPath{}, errors.New("JSONPath expression must not be empty")
	}
	if strings.TrimSpace(expr) != expr {
		return JSONPath{}, fmt.Errorf("JSONPath %q must not have leading or trailing whitespace", expr)
	}
	if len(expr) > MaxJSONPathLength {
		return JSONPath{}, fmt.Errorf("JSONPath exceeds max length %d bytes", MaxJSONPathLength)
	}
	if !utf8.ValidString(expr) {
		return JSONPath{}, errors.New("JSONPath must be valid UTF-8")
	}
	for i := range len(expr) {
		if expr[i] < 0x20 || expr[i] == 0x7f {
			return JSONPath{}, errors.New("JSONPath must not contain control characters")
		}
	}
	if expr[0] != '$' {
		return JSONPath{}, fmt.Errorf("JSONPath %q must start with '$'", expr)
	}
	if len(expr) == 1 {
		return JSONPath{}, errors.New("JSONPath '$' must specify at least one property segment")
	}

	var segments []pathSegment
	i := 1
	for i < len(expr) {
		if len(segments) >= MaxJSONPathDepth {
			return JSONPath{}, fmt.Errorf("JSONPath %q exceeds max depth %d", expr, MaxJSONPathDepth)
		}

		switch expr[i] {
		case '.':
			i++
			if i >= len(expr) {
				return JSONPath{}, fmt.Errorf("JSONPath %q has trailing '.'", expr)
			}
			if expr[i] == '.' {
				return JSONPath{}, fmt.Errorf("JSONPath %q: recursive descent '..' is not supported", expr)
			}
			if expr[i] == '*' {
				return JSONPath{}, fmt.Errorf("JSONPath %q: wildcard '*' is not supported", expr)
			}
			start := i
			for i < len(expr) && isDotIdentChar(expr[i]) {
				i++
			}
			if i == start {
				return JSONPath{}, fmt.Errorf("JSONPath %q: invalid property segment at offset %d", expr, start)
			}
			segments = append(segments, pathSegment{
				kind: segmentKey,
				key:  expr[start:i],
			})

		case '[':
			seg, nextIdx, err := parseBracketSegment(expr, i)
			if err != nil {
				return JSONPath{}, err
			}
			if len(segments) == 0 && seg.kind == segmentIndex {
				return JSONPath{}, fmt.Errorf("JSONPath %q: root payload must be a JSON object (leading array index is not supported)", expr)
			}
			segments = append(segments, seg)
			i = nextIdx

		default:
			r, _ := utf8.DecodeRuneInString(expr[i:])
			return JSONPath{}, fmt.Errorf("JSONPath %q: unexpected character %q at offset %d", expr, r, i)
		}
	}

	return JSONPath{
		raw:      expr,
		segments: segments,
	}, nil
}

func parseBracketSegment(expr string, openIdx int) (seg pathSegment, nextIdx int, err error) {
	i := openIdx + 1
	if i >= len(expr) {
		return pathSegment{}, 0, fmt.Errorf("JSONPath %q: unclosed '[' at offset %d", expr, openIdx)
	}

	if expr[i] == '\'' || expr[i] == '"' {
		quote := expr[i]
		i++
		var sb strings.Builder
		closed := false
		for i < len(expr) {
			ch := expr[i]
			if ch == '\\' {
				i++
				if i >= len(expr) {
					return pathSegment{}, 0, fmt.Errorf("JSONPath %q: dangling escape in bracket key", expr)
				}
				esc := expr[i]
				if esc != quote && esc != '\\' {
					r, _ := utf8.DecodeRuneInString(expr[i:])
					return pathSegment{}, 0, fmt.Errorf("JSONPath %q: unsupported escape '\\%c' in bracket key", expr, r)
				}
				sb.WriteByte(esc)
				i++
				continue
			}
			if ch == quote {
				closed = true
				i++
				break
			}
			sb.WriteByte(ch)
			i++
		}
		if !closed || i >= len(expr) || expr[i] != ']' {
			return pathSegment{}, 0, fmt.Errorf("JSONPath %q: malformed quoted bracket key at offset %d", expr, openIdx)
		}
		key := sb.String()
		if key == "" {
			return pathSegment{}, 0, fmt.Errorf("JSONPath %q: empty bracket key at offset %d", expr, openIdx)
		}
		return pathSegment{kind: segmentKey, key: key}, i + 1, nil
	}

	// Non-negative canonical integer index: [0] or [1..MaxJSONPathArrayIndex].
	closeIdx := strings.IndexByte(expr[i:], ']')
	if closeIdx < 0 {
		return pathSegment{}, 0, fmt.Errorf("JSONPath %q: unclosed '[' at offset %d", expr, openIdx)
	}
	rawIndex := expr[i : i+closeIdx]
	if rawIndex == "" {
		return pathSegment{}, 0, fmt.Errorf("JSONPath %q: empty '[]' segment at offset %d", expr, openIdx)
	}
	if len(rawIndex) > 1 && rawIndex[0] == '0' {
		return pathSegment{}, 0, fmt.Errorf("JSONPath %q: array index %q must not have leading zeros", expr, rawIndex)
	}
	for k := range len(rawIndex) {
		if rawIndex[k] < '0' || rawIndex[k] > '9' {
			return pathSegment{}, 0, fmt.Errorf("JSONPath %q: unsupported bracket expression [%s] (only quoted keys or non-negative integer indices are allowed)", expr, rawIndex)
		}
	}
	idxVal, convErr := strconv.Atoi(rawIndex)
	if convErr != nil || idxVal < 0 || idxVal > MaxJSONPathArrayIndex {
		return pathSegment{}, 0, fmt.Errorf("JSONPath %q: array index %q out of range 0..%d", expr, rawIndex, MaxJSONPathArrayIndex)
	}
	return pathSegment{kind: segmentIndex, index: idxVal}, i + closeIdx + 1, nil
}

func isDotIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '_' ||
		c == '-'
}

// Evaluate traverses a json.Decoder(UseNumber())-decoded JSON object document
// and returns the matched value and true, or (nil, false) when missing or JSON null.
func (p JSONPath) Evaluate(doc map[string]any) (val any, found bool) {
	if len(p.segments) == 0 || doc == nil {
		return nil, false
	}
	var cur any = doc
	for _, seg := range p.segments {
		switch seg.kind {
		case segmentKey:
			obj, ok := cur.(map[string]any)
			if !ok {
				return nil, false
			}
			next, exists := obj[seg.key]
			if !exists {
				return nil, false
			}
			cur = next
		case segmentIndex:
			arr, ok := cur.([]any)
			if !ok || seg.index < 0 || seg.index >= len(arr) {
				return nil, false
			}
			cur = arr[seg.index]
		default:
			return nil, false
		}
	}
	if cur == nil {
		return nil, false
	}
	return cur, true
}

// decodeJSONObjectDocument validates UTF-8 and single-JSON-object structure in a single
// decoding pass using json.Decoder.UseNumber() so numeric values remain exact json.Number
// (never float64). PostgreSQL JSONB NUL-safety is enforced on emitted canonical fields so
// ignored raw fields containing \u0000 do not cause false payment failures.
func decodeJSONObjectDocument(raw []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty JSON payload")
	}
	if !utf8.Valid(trimmed) {
		return nil, errors.New("JSON payload must be valid UTF-8")
	}
	if trimmed[0] != '{' {
		return nil, errors.New("JSON payload must be a valid JSON object")
	}

	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode JSON object: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected trailing data after JSON object")
	}
	if doc == nil {
		return nil, errors.New("JSON payload must be an object")
	}
	return doc, nil
}
