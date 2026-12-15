package ledger

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	// DefaultPageLimit is the default number of items returned by cursor-paginated queries.
	DefaultPageLimit = 50
	// MaxPageLimit caps per-page result count on cursor-paginated queries.
	MaxPageLimit = 100

	maxCursorBytes = 256
)

var (
	// ErrInvalidCursor indicates a malformed or corrupt opaque pagination cursor.
	ErrInvalidCursor = errors.New("invalid pagination cursor")
	// ErrNotFound indicates the requested canonical event or transaction does not exist
	// within the caller's tenant and environment scope.
	ErrNotFound = errors.New("resource not found")
)

// Cursor represents a decoded keyset pagination position ordered by (Time DESC, ID DESC).
type Cursor struct {
	Time time.Time
	ID   uuid.UUID
}

type encodedCursor struct {
	Time string `json:"t"`
	ID   string `json:"id"`
}

// EncodeCursor serializes a (timestamp, uuid) keyset position into an opaque URL-safe cursor.
func EncodeCursor(ts time.Time, id uuid.UUID) string {
	payload, err := json.Marshal(encodedCursor{
		Time: ts.UTC().Format(time.RFC3339Nano),
		ID:   id.String(),
	})
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(payload)
}

// DecodeCursor strictly decodes and validates an opaque base64url keyset cursor.
func DecodeCursor(raw string) (Cursor, error) {
	if raw == "" || len(raw) > maxCursorBytes || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\r\n") {
		return Cursor{}, ErrInvalidCursor
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return Cursor{}, ErrInvalidCursor
	}

	var ec encodedCursor
	dec := json.NewDecoder(bytes.NewReader(decoded))
	dec.DisallowUnknownFields()
	if decErr := dec.Decode(&ec); decErr != nil {
		return Cursor{}, ErrInvalidCursor
	}
	var trailing any
	if trailErr := dec.Decode(&trailing); !errors.Is(trailErr, io.EOF) {
		return Cursor{}, ErrInvalidCursor
	}

	ts, err := time.Parse(time.RFC3339Nano, ec.Time)
	if err != nil || ts.IsZero() {
		return Cursor{}, ErrInvalidCursor
	}
	id, err := uuid.Parse(ec.ID)
	if err != nil || id == uuid.Nil {
		return Cursor{}, ErrInvalidCursor
	}

	return Cursor{
		Time: ts.UTC(),
		ID:   id,
	}, nil
}

// NormalizePageLimit clamps a requested page limit into [1, MaxPageLimit],
// applying DefaultPageLimit when limit <= 0.
func NormalizePageLimit(limit int) (int, error) {
	if limit == 0 {
		return DefaultPageLimit, nil
	}
	if limit < 0 || limit > MaxPageLimit {
		return 0, fmt.Errorf("limit must be between 1 and %d", MaxPageLimit)
	}
	return limit, nil
}
