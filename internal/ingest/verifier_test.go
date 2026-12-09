package ingest

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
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

	// Expired past timestamp must return ErrTimestampExpired.
	expiredHeader := http.Header{}
	expiredHeader.Set("Stripe-Signature", ComputeStripeSignatureHeader(primary, now.Add(-10*time.Minute), rawBody))
	if err := VerifySignature(ProviderStripe, expiredHeader, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrTimestampExpired) {
		t.Fatalf("VerifySignature(expired) err = %v, want ErrTimestampExpired", err)
	}

	// Far-future timestamp must also return ErrTimestampExpired.
	futureHeader := http.Header{}
	futureHeader.Set("Stripe-Signature", ComputeStripeSignatureHeader(primary, now.Add(10*time.Minute), rawBody))
	if err := VerifySignature(ProviderStripe, futureHeader, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrTimestampExpired) {
		t.Fatalf("VerifySignature(future) err = %v, want ErrTimestampExpired", err)
	}

	// Missing or malformed headers must return ErrInvalidSignature.
	for _, bad := range []string{"", "t=1700000500", "v1=abcd", "t=notanumber,v1=" + strings.Repeat("aa", 32)} {
		h := http.Header{}
		if bad != "" {
			h.Set("Stripe-Signature", bad)
		}
		if err := VerifySignature(ProviderStripe, h, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("VerifySignature(bad=%q) err = %v, want ErrInvalidSignature", bad, err)
		}
	}
}

func TestVerifyCustomHMACSignature(t *testing.T) {
	t.Parallel()

	now := time.Unix(1700000500, 0)
	primary := []byte("synthetic_custom_primary_secret")
	secondary := []byte("synthetic_custom_secondary_secret")
	rawBody := []byte(`{"id":"custom_evt_001","type":"transfer.settled","amount_minor":450000}`)

	// Default headers + sha256= prefix + Unix timestamp.
	tsUnix := strconv.FormatInt(now.Unix(), 10)
	h := http.Header{}
	h.Set("X-Webhook-Timestamp", tsUnix)
	h.Set("X-Webhook-Signature", ComputeCustomHMACSignature(primary, tsUnix, rawBody))
	if err := VerifySignature(ProviderCustomHMAC, h, rawBody, primary, secondary, 5*time.Minute, nil, now); err != nil {
		t.Fatalf("VerifySignature(custom default) error = %v", err)
	}

	// Custom configured headers + raw hex (no sha256= prefix) + RFC3339 timestamp + secondary secret.
	cfg := []byte(`{"signature_header":"X-Partner-Sig","timestamp_header":"X-Partner-Time"}`)
	tsRFC := now.UTC().Format(time.RFC3339)
	h2 := http.Header{}
	h2.Set("X-Partner-Time", tsRFC)
	h2.Set("X-Partner-Sig", strings.TrimPrefix(ComputeCustomHMACSignature(secondary, tsRFC, rawBody), "sha256="))
	if err := VerifySignature(ProviderCustomHMAC, h2, rawBody, primary, secondary, 5*time.Minute, cfg, now); err != nil {
		t.Fatalf("VerifySignature(custom config + secondary) error = %v", err)
	}

	// Expired custom timestamp.
	oldTS := strconv.FormatInt(now.Add(-15*time.Minute).Unix(), 10)
	hOld := http.Header{}
	hOld.Set("X-Webhook-Timestamp", oldTS)
	hOld.Set("X-Webhook-Signature", ComputeCustomHMACSignature(primary, oldTS, rawBody))
	if err := VerifySignature(ProviderCustomHMAC, hOld, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrTimestampExpired) {
		t.Fatalf("VerifySignature(custom expired) err = %v, want ErrTimestampExpired", err)
	}

	// Unsupported provider.
	if err := VerifySignature("unknown_provider", h, rawBody, primary, nil, 5*time.Minute, nil, now); !errors.Is(err, ErrUnsupportedProvider) {
		t.Fatalf("VerifySignature(unsupported) err = %v, want ErrUnsupportedProvider", err)
	}
}

func TestExtractEventMetadataAndScrubHeaders(t *testing.T) {
	t.Parallel()

	stripeBody := []byte(`{"id":"evt_123","type":"payout.paid","amount":9007199254740993}`)
	meta, err := ExtractEventMetadata(ProviderStripe, http.Header{}, stripeBody, nil)
	if err != nil {
		t.Fatalf("ExtractEventMetadata(stripe) error = %v", err)
	}
	if meta.ExternalEventID != "evt_123" || meta.ProviderEventType != "payout.paid" {
		t.Fatalf("unexpected stripe meta: %+v", meta)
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

	// Missing ID and invalid JSON must fail.
	for _, bad := range [][]byte{nil, []byte(`not json`), []byte(`[]`), []byte(`{"type":"no_id"}`)} {
		if _, badErr := ExtractEventMetadata(ProviderStripe, http.Header{}, bad, nil); !errors.Is(badErr, ErrInvalidPayload) {
			t.Fatalf("bad body %q err = %v, want ErrInvalidPayload", bad, badErr)
		}
	}

	// Header scrubbing must drop Authorization, Cookie, and signature headers.
	rawHeaders := http.Header{}
	rawHeaders.Set("Content-Type", "application/json")
	rawHeaders.Set("User-Agent", "Stripe/1.0")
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
	if parsed["content-type"] != "application/json" || parsed["user-agent"] != "Stripe/1.0" {
		t.Fatalf("missing allowlisted headers: %+v", parsed)
	}
	for _, forbidden := range []string{"authorization", "cookie", "stripe-signature", "x-webhook-signature"} {
		if _, exists := parsed[forbidden]; exists {
			t.Fatalf("ScrubHeaders leaked forbidden header %q: %+v", forbidden, parsed)
		}
	}
}
