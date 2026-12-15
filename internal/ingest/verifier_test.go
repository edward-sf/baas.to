package ingest

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestVerifyStripeSignature(t *testing.T) {
	t.Parallel()

	now := time.Unix(1700000500, 0)
	primary := []byte("synthetic_stripe_primary_secret")
	secondary := []byte("synthetic_stripe_secondary_secret")
	// Deliberate non-canonical JSON spacing and integer amount to prove exact wire bytes are verified.
	rawBody := []byte(`{ "id" : "evt_synth_001", "type" : "payment_intent.succeeded", "amount_minor" : 1999 }`)

	validHeader := http.Header{}
	validHeader.Set("Stripe-Signature", ComputeStripeSignatureHeader(primary, now.Add(-30*time.Second), rawBody))
	if err := VerifySignature(ProviderStripe, validHeader, rawBody, primary, secondary, 5*time.Minute, nil, now); err != nil {
		t.Fatalf("VerifySignature(valid primary) error = %v", err)
	}

	// Dual-secret rotation: secondary secret must also verify.
	secondaryHeader := http.Header{}
	secondaryHeader.Set("Stripe-Signature", ComputeStripeSignatureHeader(secondary, now.Add(-10*time.Second), rawBody))
	if err := VerifySignature(ProviderStripe, secondaryHeader, rawBody, primary, secondary, 5*time.Minute, nil, now); err != nil {
		t.Fatalf("VerifySignature(valid secondary) error = %v", err)
	}

	// Multiple v1 values (Stripe-side rotation format).
	multiHeader := http.Header{}
	ts := strconv.FormatInt(now.Unix(), 10)
	multiHeader.Set("Stripe-Signature", "t="+ts+",v1="+strings.Repeat("00", 32)+","+strings.TrimPrefix(ComputeStripeSignatureHeader(primary, now, rawBody), "t="+ts+","))
	if err := VerifySignature(ProviderStripe, multiHeader, rawBody, primary, nil, 5*time.Minute, nil, now); err != nil {
		t.Fatalf("VerifySignature(multi v1) error = %v", err)
	}

	// Mutating even a single whitespace byte must invalidate the signature.
	alteredBody := []byte(`{"id":"evt_synth_001","type":"payment_intent.succeeded","amount_minor":1999}`)
	if err := VerifySignature(ProviderStripe, validHeader, alteredBody, primary, secondary, 5*time.Minute, nil, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifySignature(altered wire bytes) err = %v, want ErrInvalidSignature", err)
	}

	// Expired past timestamp with VALID HMAC must return ErrTimestampExpired.
	expiredHeader := http.Header{}
	expiredHeader.Set("Stripe-Signature", ComputeStripeSignatureHeader(primary, now.Add(-10*time.Minute), rawBody))
	if err := VerifySignature(ProviderStripe, expiredHeader, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrTimestampExpired) {
		t.Fatalf("VerifySignature(expired) err = %v, want ErrTimestampExpired", err)
	}

	// Expired timestamp with WRONG HMAC must return ErrInvalidSignature (no replay-window oracle).
	forgedExpiredHeader := http.Header{}
	forgedExpiredHeader.Set("Stripe-Signature", ComputeStripeSignatureHeader([]byte("forged"), now.Add(-10*time.Minute), rawBody))
	if err := VerifySignature(ProviderStripe, forgedExpiredHeader, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifySignature(forged expired) err = %v, want ErrInvalidSignature", err)
	}

	// Far-future timestamps (including >292 years that would overflow time.Duration) must return ErrTimestampExpired.
	for _, farUnix := range []int64{now.Add(10 * time.Minute).Unix(), 20000000000, math.MaxInt64} {
		farTS := strconv.FormatInt(farUnix, 10)
		farHeader := http.Header{}
		farHeader.Set("Stripe-Signature", "t="+farTS+",v1="+strings.ToLower(strings.TrimPrefix(ComputeCustomHMACSignature(primary, farTS, rawBody), "sha256=")))
		if err := VerifySignature(ProviderStripe, farHeader, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrTimestampExpired) {
			t.Fatalf("VerifySignature(far-future t=%d) err = %v, want ErrTimestampExpired", farUnix, err)
		}
	}

	// Duplicate t=, oversized header, too many v1 entries, and malformed headers must fail with ErrInvalidSignature.
	tooManyV1 := "t=" + ts + strings.Repeat(",v1="+strings.Repeat("aa", 32), maxStripeV1Signatures+1)
	badHeaders := []string{
		"",
		"t=1700000500",
		"v1=abcd",
		"t=notanumber,v1=" + strings.Repeat("aa", 32),
		"t=" + ts + ",t=" + ts + ",v1=" + strings.TrimPrefix(ComputeCustomHMACSignature(primary, ts, rawBody), "sha256="),
		"t=,t=" + ts + ",v1=" + strings.TrimPrefix(ComputeCustomHMACSignature(primary, ts, rawBody), "sha256="),
		tooManyV1,
		"t=" + ts + ",v1=" + strings.Repeat("a", maxStripeSignatureHeaderBytes),
	}
	for _, bad := range badHeaders {
		h := http.Header{}
		if bad != "" {
			h.Set("Stripe-Signature", bad)
		}
		if err := VerifySignature(ProviderStripe, h, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("VerifySignature(bad len=%d) err = %v, want ErrInvalidSignature", len(bad), err)
		}
	}
}

func TestVerifyCustomHMACSignature(t *testing.T) {
	t.Parallel()

	now := time.Unix(1700000500, 0)
	primary := []byte("synthetic_custom_primary_secret")
	secondary := []byte("synthetic_custom_secondary_secret")
	rawBody := []byte(`{"id":"custom_evt_001","type":"transfer.settled","amount_minor":450000}`)

	// Default headers + uppercase SHA256= prefix + Unix timestamp.
	tsUnix := strconv.FormatInt(now.Unix(), 10)
	h := http.Header{}
	h.Set("X-Webhook-Timestamp", tsUnix)
	h.Set("X-Webhook-Signature", "SHA256="+strings.TrimPrefix(ComputeCustomHMACSignature(primary, tsUnix, rawBody), "sha256="))
	if err := VerifySignature(ProviderCustomHMAC, h, rawBody, primary, secondary, 5*time.Minute, nil, now); err != nil {
		t.Fatalf("VerifySignature(custom default uppercase SHA256) error = %v", err)
	}

	// Custom configured headers + raw hex + RFC3339 timestamp + secondary secret.
	cfg := []byte(`{"signature_header":"X-Partner-Sig","timestamp_header":"X-Partner-Time"}`)
	tsRFC := now.UTC().Format(time.RFC3339)
	h2 := http.Header{}
	h2.Set("X-Partner-Time", tsRFC)
	h2.Set("X-Partner-Sig", strings.TrimPrefix(ComputeCustomHMACSignature(secondary, tsRFC, rawBody), "sha256="))
	if err := VerifySignature(ProviderCustomHMAC, h2, rawBody, primary, secondary, 5*time.Minute, cfg, now); err != nil {
		t.Fatalf("VerifySignature(custom config + secondary) error = %v", err)
	}

	// Far-future RFC3339 timestamp (year 9999, >292 years ahead) must return ErrTimestampExpired.
	farRFC := "9999-12-31T23:59:59Z"
	hFar := http.Header{}
	hFar.Set("X-Webhook-Timestamp", farRFC)
	hFar.Set("X-Webhook-Signature", ComputeCustomHMACSignature(primary, farRFC, rawBody))
	if err := VerifySignature(ProviderCustomHMAC, hFar, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrTimestampExpired) {
		t.Fatalf("VerifySignature(custom year-9999) err = %v, want ErrTimestampExpired", err)
	}

	// Expired custom timestamp with valid HMAC -> ErrTimestampExpired; wrong HMAC -> ErrInvalidSignature.
	oldTS := strconv.FormatInt(now.Add(-15*time.Minute).Unix(), 10)
	hOld := http.Header{}
	hOld.Set("X-Webhook-Timestamp", oldTS)
	hOld.Set("X-Webhook-Signature", ComputeCustomHMACSignature(primary, oldTS, rawBody))
	if err := VerifySignature(ProviderCustomHMAC, hOld, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrTimestampExpired) {
		t.Fatalf("VerifySignature(custom expired) err = %v, want ErrTimestampExpired", err)
	}
	hOldForged := http.Header{}
	hOldForged.Set("X-Webhook-Timestamp", oldTS)
	hOldForged.Set("X-Webhook-Signature", ComputeCustomHMACSignature([]byte("forged"), oldTS, rawBody))
	if err := VerifySignature(ProviderCustomHMAC, hOldForged, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifySignature(custom forged expired) err = %v, want ErrInvalidSignature", err)
	}

	// Unsupported provider.
	if err := VerifySignature("unknown_provider", h, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrUnsupportedProvider) {
		t.Fatalf("VerifySignature(unsupported) err = %v, want ErrUnsupportedProvider", err)
	}
}

func TestExtractEventMetadataAndScrubHeaders(t *testing.T) {
	t.Parallel()

	// Large integer ID (> 2^53) must preserve exact digits via json.Number (no float64 coercion)
	// for custom HMAC sources, while Stripe strictly requires a JSON string event ID.
	largeIDBody := []byte(`{"id":9007199254740993,"type":"payout.paid"}`)
	if _, stripeErr := ExtractEventMetadata(ProviderStripe, http.Header{}, largeIDBody, nil); !errors.Is(stripeErr, ErrInvalidPayload) {
		t.Fatalf("ExtractEventMetadata(stripe numeric id) err = %v, want ErrInvalidPayload", stripeErr)
	}
	meta, err := ExtractEventMetadata(ProviderCustomHMAC, http.Header{}, largeIDBody, nil)
	if err != nil {
		t.Fatalf("ExtractEventMetadata(custom large int id) error = %v", err)
	}
	if meta.ExternalEventID != "9007199254740993" || meta.ProviderEventType != "payout.paid" {
		t.Fatalf("unexpected large int meta: %+v", meta)
	}

	// Multi-byte UTF-8 type exceeding 256 bytes must truncate on a valid rune boundary.
	longUTF8Type := strings.Repeat("€", 100) // 300 bytes
	utf8Meta, utf8Err := ExtractEventMetadata(ProviderStripe, http.Header{}, []byte(`{"id":"evt_utf8","type":"`+longUTF8Type+`"}`), nil)
	if utf8Err != nil {
		t.Fatalf("ExtractEventMetadata(utf8 type) error = %v", utf8Err)
	}
	if !utf8.ValidString(utf8Meta.ProviderEventType) || len(utf8Meta.ProviderEventType) > MaxExternalEventIDLength {
		t.Fatalf("truncated ProviderEventType invalid or too long: len=%d valid=%v", len(utf8Meta.ProviderEventType), utf8.ValidString(utf8Meta.ProviderEventType))
	}

	// Custom HMAC prefers configured event ID/type headers over body fields.
	customHeaders := http.Header{}
	customHeaders.Set("X-Webhook-Event-Id", "hdr_evt_999")
	customHeaders.Set("X-Webhook-Event-Type", "wire.settled")
	meta, err = ExtractEventMetadata(ProviderCustomHMAC, customHeaders, []byte(`{"id":"body_id"}`), nil)
	if err != nil {
		t.Fatalf("ExtractEventMetadata(custom) error = %v", err)
	}
	if meta.ExternalEventID != "hdr_evt_999" || meta.ProviderEventType != "wire.settled" {
		t.Fatalf("unexpected custom meta: %+v", meta)
	}

	// Oversized external_event_id must be rejected cleanly before Postgres insert.
	tooLongID := strings.Repeat("a", MaxExternalEventIDLength+1)
	if _, lenErr := ExtractEventMetadata(ProviderStripe, http.Header{}, []byte(`{"id":"`+tooLongID+`"}`), nil); !errors.Is(lenErr, ErrInvalidPayload) {
		t.Fatalf("oversized event ID err = %v, want ErrInvalidPayload", lenErr)
	}

	// Trailing garbage, multi-value JSON, NUL bytes, non-objects, and invalid JSON must fail.
	badBodies := [][]byte{
		nil,
		[]byte(`not json`),
		[]byte(`[]`),
		[]byte(`{"type":"no_id"}`),
		[]byte(`{"id":"evt_1","type":"x"} trailing`),
		[]byte(`{"id":"evt_1"}{"id":"evt_2"}`),
		[]byte(`{"id":"evt\u0000nul","type":"x"}`),
		[]byte(`{"id":"evt_ok","type":"bad\u0000type"}`),
	}
	for _, bad := range badBodies {
		if _, badErr := ExtractEventMetadata(ProviderStripe, http.Header{}, bad, nil); !errors.Is(badErr, ErrInvalidPayload) {
			t.Fatalf("bad body %q err = %v, want ErrInvalidPayload", bad, badErr)
		}
	}

	// Invalid UTF-8 in X-Webhook-Event-Id header must return ErrInvalidPayload (not Postgres 500).
	badUTF8Headers := http.Header{}
	badUTF8Headers.Set("X-Webhook-Event-Id", "evt_\xff_invalid")
	if _, hdrErr := ExtractEventMetadata(ProviderCustomHMAC, badUTF8Headers, []byte(`{"id":"fallback"}`), nil); !errors.Is(hdrErr, ErrInvalidPayload) {
		t.Fatalf("invalid UTF-8 header err = %v, want ErrInvalidPayload", hdrErr)
	}

	// SanitizeContentType rejects invalid UTF-8 / NUL and bounds length.
	if got := SanitizeContentType("application/json\x00evil"); got != "application/json" {
		t.Fatalf("SanitizeContentType(nul) = %q, want application/json", got)
	}
	if got := SanitizeContentType("text/" + strings.Repeat("a", 400)); len(got) > maxContentTypeBytes {
		t.Fatalf("SanitizeContentType(long) len = %d, want <= %d", len(got), maxContentTypeBytes)
	}

	// Header scrubbing must drop Authorization, Cookie, signature headers, invalid UTF-8, and cap values.
	rawHeaders := http.Header{}
	rawHeaders.Set("Content-Type", "application/json")
	rawHeaders.Set("User-Agent", strings.Repeat("U", 2000))
	rawHeaders.Set("X-Webhook-Event-Type", "bad\x00value")
	rawHeaders.Set("Authorization", "Bearer synthetic_secret_token")
	rawHeaders.Set("Cookie", "session=synthetic_cookie")
	rawHeaders.Set("Stripe-Signature", "t=1,v1=synthetic_sig")
	rawHeaders.Set("X-Webhook-Signature", "sha256=synthetic_sig")

	scrubbed, err := ScrubHeaders(rawHeaders)
	if err != nil {
		t.Fatalf("ScrubHeaders() error = %v", err)
	}
	var parsed map[string]string
	if err := json.Unmarshal(scrubbed, &parsed); err != nil {
		t.Fatalf("json.Unmarshal(scrubbed) error = %v", err)
	}
	if parsed["content-type"] != "application/json" || len(parsed["user-agent"]) != maxScrubbedHeaderValueBytes {
		t.Fatalf("unexpected allowlisted headers: %+v", parsed)
	}
	for _, forbidden := range []string{"authorization", "cookie", "stripe-signature", "x-webhook-signature", "x-webhook-event-type"} {
		if _, exists := parsed[forbidden]; exists {
			t.Fatalf("ScrubHeaders leaked forbidden/invalid header %q: %+v", forbidden, parsed)
		}
	}

	// Guardrail against allowlist drift: every header persisted by ScrubHeaders must be
	// rejected as a custom_hmac signature_header so raw HMAC digests are never stored.
	for _, hdr := range allowedHeaderKeys {
		cfgBytes, mErr := json.Marshal(map[string]string{
			"signature_header": hdr,
			"timestamp_header": "",
		})
		if mErr != nil {
			t.Fatalf("marshal config for %q: %v", hdr, mErr)
		}
		if _, cfgErr := ParseCustomHMACConfig(cfgBytes); cfgErr == nil {
			t.Fatalf("ParseCustomHMACConfig accepted ScrubHeaders allowlisted header %q as signature_header", hdr)
		}
	}
}
