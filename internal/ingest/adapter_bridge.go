package ingest

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/adapter"
	"github.com/living-metal/bronze/internal/adapter/customhmac"
	"github.com/living-metal/bronze/internal/adapter/stripe"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/db/sqlcgen"
)

const (
	maxSourceReplayWindowSeconds = 86400
	maxSourceNameBytes           = 255
)

// NewBuiltinRegistry builds a thread-safe adapter.Registry pre-populated with built-in
// adapters for "stripe" (Payments/Connect/Treasury) and "custom_hmac" (configurable
// HMAC-SHA256/SHA512 + declarative JSONPath normalization).
func NewBuiltinRegistry() (*adapter.Registry, error) {
	reg := adapter.NewRegistry()
	if err := reg.Register(stripe.New()); err != nil {
		return nil, fmt.Errorf("register stripe adapter: %w", err)
	}
	if err := reg.Register(customhmac.New()); err != nil {
		return nil, fmt.Errorf("register custom_hmac adapter: %w", err)
	}
	return reg, nil
}

// ValidateSourceCreate validates CreateSourceParams against the adapter registry and
// public.sources database constraints before persisting a new row. Empty Config is
// normalized in-place to `{}` so Postgres JSONB NOT NULL inserts never fail.
func ValidateSourceCreate(reg *adapter.Registry, params *sqlcgen.CreateSourceParams) error {
	if reg == nil {
		return errors.New("adapter registry must not be nil")
	}
	if params == nil {
		return errors.New("create source params must not be nil")
	}
	if params.ID == uuid.Nil {
		return errors.New("source id is required")
	}
	if params.TenantID == uuid.Nil {
		return errors.New("source tenant_id is required")
	}
	if err := validateSourceName(params.Name); err != nil {
		return err
	}
	if !db.Environment(params.Environment).Valid() {
		return fmt.Errorf("invalid environment %q: must be sandbox or live", params.Environment)
	}
	switch params.Status {
	case "active", "paused", "disabled":
	default:
		return fmt.Errorf("invalid source status %q", params.Status)
	}
	if len(params.SigningSecretCiphertext) == 0 {
		return errors.New("signing_secret_ciphertext is required")
	}
	if params.KeyVersion <= 0 {
		return errors.New("key_version must be positive")
	}
	hasSecondarySecret := len(params.SecondarySecretCiphertext) > 0
	hasSecondaryVersion := params.SecondaryKeyVersion != nil
	if hasSecondarySecret != hasSecondaryVersion {
		return errors.New("secondary_secret_ciphertext and secondary_key_version must both be set or both be unset")
	}
	if !hasSecondarySecret {
		params.SecondarySecretCiphertext = nil
	}
	if hasSecondaryVersion && *params.SecondaryKeyVersion <= 0 {
		return errors.New("secondary_key_version must be positive")
	}
	if params.ReplayWindowSeconds <= 0 || params.ReplayWindowSeconds > maxSourceReplayWindowSeconds {
		return fmt.Errorf("replay_window_seconds must be in 1..%d", maxSourceReplayWindowSeconds)
	}

	if len(bytes.TrimSpace(params.Config)) == 0 {
		params.Config = []byte(`{}`)
	}
	return reg.ValidateSource(params.Provider, params.Config)
}

func validateSourceName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return errors.New("source name is required")
	}
	if len(name) > maxSourceNameBytes {
		return fmt.Errorf("source name exceeds max length %d", maxSourceNameBytes)
	}
	if !utf8.ValidString(name) {
		return errors.New("source name must be valid UTF-8")
	}
	for i := range len(name) {
		if name[i] < 0x20 || name[i] == 0x7f {
			return errors.New("source name must not contain control characters")
		}
	}
	return nil
}
