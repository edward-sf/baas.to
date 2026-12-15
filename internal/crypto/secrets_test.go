package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func syntheticKeyBytes(seed byte) []byte {
	key := make([]byte, KeySize)
	for i := range key {
		key[i] = seed + byte(i)
	}
	return key
}

func TestParseKeyMaterial(t *testing.T) {
	t.Parallel()

	raw := syntheticKeyBytes(1)

	fromHex, err := ParseKeyMaterial(hex.EncodeToString(raw))
	if err != nil || !bytes.Equal(fromHex, raw) {
		t.Fatalf("ParseKeyMaterial(hex) = (%x, %v), want match", fromHex, err)
	}

	stdB64 := base64.StdEncoding.EncodeToString(raw)
	fromStdB64, err := ParseKeyMaterial(stdB64)
	if err != nil || !bytes.Equal(fromStdB64, raw) {
		t.Fatalf("ParseKeyMaterial(std b64) = (%x, %v), want match", fromStdB64, err)
	}

	fromRawB64, err := ParseKeyMaterial(base64.RawStdEncoding.EncodeToString(raw))
	if err != nil || !bytes.Equal(fromRawB64, raw) {
		t.Fatalf("ParseKeyMaterial(raw b64) = (%x, %v), want match", fromRawB64, err)
	}

	// Non-canonical trailing pad bit: last base64 char of 32-byte key (43 chars + "=") has 2 unused LSBs.
	nonCanonical := stdB64[:42] + "B="
	if nonCanonical == stdB64 {
		nonCanonical = stdB64[:42] + "C="
	}

	for _, bad := range []string{
		"",
		"   ",
		"too-short",
		base64.StdEncoding.EncodeToString([]byte("16-byte-key-only")),
		stdB64[:12] + "\n" + stdB64[12:],
		stdB64[:12] + "\r\n" + stdB64[12:],
		nonCanonical,
	} {
		if _, err := ParseKeyMaterial(bad); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("ParseKeyMaterial(%q) err = %v, want ErrInvalidKey", bad, err)
		}
	}
}

func TestKeyringEncryptDecryptAndRotation(t *testing.T) {
	t.Parallel()

	k1 := syntheticKeyBytes(10)
	k2 := syntheticKeyBytes(42)

	krV1, err := NewKeyring(1, map[int32][]byte{1: k1})
	if err != nil {
		t.Fatalf("NewKeyring(v1) error = %v", err)
	}

	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())
	aadV1 := SourceSecretAAD(tenantID, "live", sourceID, 1)

	plaintext := []byte("synthetic_webhook_signing_secret_value")
	ct1, ver1, err := krV1.Encrypt(plaintext, aadV1)
	if err != nil {
		t.Fatalf("Encrypt(v1) error = %v", err)
	}
	if ver1 != 1 {
		t.Fatalf("version = %d, want 1", ver1)
	}

	// Nonce randomness: encrypting twice must yield distinct ciphertexts.
	ct1Again, _, err := krV1.Encrypt(plaintext, aadV1)
	if err != nil {
		t.Fatalf("Encrypt(v1 again) error = %v", err)
	}
	if bytes.Equal(ct1, ct1Again) {
		t.Fatal("two encryptions of identical plaintext produced identical ciphertext")
	}

	// Rotate to v2 keyring retaining v1 for seamless decryption of existing secrets.
	krV2, err := NewKeyring(2, map[int32][]byte{1: k1, 2: k2})
	if err != nil {
		t.Fatalf("NewKeyring(v2) error = %v", err)
	}

	decrypted, err := krV2.Decrypt(1, ct1, aadV1)
	if err != nil {
		t.Fatalf("Decrypt(v1 on v2 keyring) error = %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted = %q, want %q", decrypted, plaintext)
	}

	// Cross-tenant/cross-source AAD transplant must fail authentication.
	otherTenantAAD := SourceSecretAAD(uuid.Must(uuid.NewV7()), "live", sourceID, 1)
	if _, err := krV2.Decrypt(1, ct1, otherTenantAAD); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Decrypt with wrong AAD err = %v, want ErrDecryptFailed", err)
	}

	// Tampered ciphertext must fail authentication.
	tampered := append([]byte(nil), ct1...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := krV2.Decrypt(1, tampered, aadV1); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Decrypt with tampered bytes err = %v, want ErrDecryptFailed", err)
	}

	// Unknown version must fail cleanly.
	if _, err := krV2.Decrypt(99, ct1, aadV1); !errors.Is(err, ErrUnknownKeyVersion) {
		t.Fatalf("Decrypt with unknown version err = %v, want ErrUnknownKeyVersion", err)
	}

	// Empty plaintext and truncated ciphertext must fail.
	if _, _, err := krV2.Encrypt(nil, aadV1); err == nil {
		t.Fatal("expected error encrypting empty plaintext")
	}
	if _, err := krV2.Decrypt(2, []byte("short"), aadV1); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Decrypt truncated ciphertext err = %v, want ErrDecryptFailed", err)
	}
}

func TestKeyringRedaction(t *testing.T) {
	t.Parallel()

	raw := syntheticKeyBytes(99)
	encoded := base64.StdEncoding.EncodeToString(raw)
	kr, err := NewSingleKeyring(1, encoded)
	if err != nil {
		t.Fatalf("NewSingleKeyring() error = %v", err)
	}

	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("loaded keyring", slog.Any("keyring", kr))
	jsonBytes, err := json.Marshal(kr)
	if err != nil {
		t.Fatalf("json.Marshal(keyring) error = %v", err)
	}

	hexRaw := hex.EncodeToString(raw)
	for _, out := range []string{logBuf.String(), kr.String(), fmt.Sprintf("%#v", kr), string(jsonBytes)} {
		if strings.Contains(out, encoded) || strings.Contains(out, hexRaw) {
			t.Fatalf("keyring output leaked key material: %s", out)
		}
	}
}

func TestRouteSecretAADAndGenerateSigningSecret(t *testing.T) {
	t.Parallel()

	s1, err := GenerateSigningSecret()
	if err != nil {
		t.Fatalf("GenerateSigningSecret() error = %v", err)
	}
	s2, err := GenerateSigningSecret()
	if err != nil {
		t.Fatalf("GenerateSigningSecret() second error = %v", err)
	}
	if !strings.HasPrefix(s1, "baas_sig_") || len(s1) != len("baas_sig_")+43 || s1 == s2 {
		t.Fatalf("unexpected generated signing secrets: s1=%q len=%d", s1, len(s1))
	}

	tenantID := uuid.Must(uuid.NewV7())
	routeID := uuid.Must(uuid.NewV7())
	srcAAD := SourceSecretAAD(tenantID, "live", routeID, 1)
	rtAAD := RouteSecretAAD(tenantID, "live", routeID, 1)
	if bytes.Equal(srcAAD, rtAAD) {
		t.Fatal("RouteSecretAAD must be domain-separated from SourceSecretAAD")
	}
}
