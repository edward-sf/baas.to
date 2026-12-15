package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

func TestAPIKeyGenerationParsingAndHashing(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		env        string
		wantPrefix string
	}{
		{env: "live", wantPrefix: "baas_live_"},
		{env: "sandbox", wantPrefix: "baas_test_"},
	} {
		plaintext, prefix, salt, hash, err := GenerateAPIKey(tc.env)
		if err != nil {
			t.Fatalf("GenerateAPIKey(%q) error = %v", tc.env, err)
		}
		if !strings.HasPrefix(prefix, tc.wantPrefix) {
			t.Fatalf("prefix = %q, want prefix %q", prefix, tc.wantPrefix)
		}
		if !strings.HasPrefix(plaintext, prefix+"_") {
			t.Fatalf("plaintext does not start with %q_", prefix)
		}
		if len(salt) != apiKeySaltBytes || len(hash) != 32 {
			t.Fatalf("unexpected salt=%d hash=%d lengths", len(salt), len(hash))
		}

		parsedPrefix, err := ParseAPIKeyPrefix(plaintext)
		if err != nil || parsedPrefix != prefix {
			t.Fatalf("ParseAPIKeyPrefix() = (%q, %v), want (%q, nil)", parsedPrefix, err, prefix)
		}
		if !bytes.Equal(HashAPIKey(salt, plaintext), hash) {
			t.Fatal("HashAPIKey mismatch for generated plaintext")
		}
		expectedMAC := hmac.New(sha256.New, salt)
		_, _ = expectedMAC.Write([]byte(plaintext))
		if !bytes.Equal(hash, expectedMAC.Sum(nil)) {
			t.Fatal("HashAPIKey does not match keyed HMAC-SHA-256(salt, plaintext)")
		}
		if bytes.Equal(HashAPIKey(salt, plaintext+"x"), hash) {
			t.Fatal("HashAPIKey matched mutated plaintext")
		}
		altSalt := append([]byte(nil), salt...)
		altSalt[0] ^= 0xff
		if bytes.Equal(HashAPIKey(altSalt, plaintext), hash) {
			t.Fatal("HashAPIKey matched different salt")
		}
	}

	if _, _, _, _, err := GenerateAPIKey("staging"); err == nil {
		t.Fatal("expected error for invalid environment")
	}

	badTokens := []string{
		"",
		"   ",
		"other_live_12345678_secretvalue1234",
		"baas_prod_12345678_secretvalue1234",
		"baas_live_abc_secretvalue1234", // prefix too short (<4)
		"baas_live_12345678901234567_secretvalue1234", // prefix too long (>16)
		"baas_live_1234_short",                        // secret too short (<8)
		"baas_live_1234-5678_secretvalue1234",         // non-alnum prefix
		"baas_live_12345678_secret with space",
		" baas_live_12345678_secretvalue1234",
	}
	for _, tok := range badTokens {
		if _, err := ParseAPIKeyPrefix(tok); !errors.Is(err, ErrInvalidAPIKeyFormat) {
			t.Fatalf("ParseAPIKeyPrefix(%q) = %v, want ErrInvalidAPIKeyFormat", tok, err)
		}
	}
}
