package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/crypto"
	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/ingest"
)

type stubStore struct {
	seen     map[string]uuid.UUID
	forceErr error
}

func (s *stubStore) PersistWebhook(_ context.Context, params ingest.PersistParams) (ingest.PersistResult, error) {
	if s.forceErr != nil {
		return ingest.PersistResult{}, s.forceErr
	}
	key := params.SourceID.String() + ":" + params.ExternalEventID
	if _, exists := s.seen[key]; exists {
		return ingest.PersistResult{Duplicate: true}, nil
	}
	id := uuid.Must(uuid.NewV7())
	s.seen[key] = id
	return ingest.PersistResult{Duplicate: false, RawEventID: id}, nil
}

func TestIngestHTTPHandler(t *testing.T) {
	t.Parallel()

	key := make([]byte, crypto.KeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	kr, err := crypto.NewKeyring(1, map[int32][]byte{1: key})
	if err != nil {
		t.Fatalf("NewKeyring() error = %v", err)
	}

	now := time.Unix(1700002000, 0)
	tenantID := uuid.Must(uuid.NewV7())
	activeSourceID := uuid.Must(uuid.NewV7())
	customSourceID := uuid.Must(uuid.NewV7())
	pausedSourceID := uuid.Must(uuid.NewV7())
	unsupportedSourceID := uuid.Must(uuid.NewV7())
	secret := []byte("synthetic_http_stripe_secret")

	seal := func(srcID uuid.UUID) []byte {
		aad := crypto.SourceSecretAAD(tenantID, string(db.EnvLive), srcID, 1)
		ct, _, encErr := kr.Encrypt(secret, aad)
		if encErr != nil {
			t.Fatalf("Encrypt() error = %v", encErr)
		}
		return ct
	}

	sources := map[uuid.UUID]db.SourceContext{
		activeSourceID: {
			SourceID:                activeSourceID,
			TenantID:                tenantID,
			Environment:             db.EnvLive,
			Provider:                ingest.ProviderStripe,
			Status:                  "active",
			SigningSecretCiphertext: seal(activeSourceID),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		},
		customSourceID: {
			SourceID:                customSourceID,
			TenantID:                tenantID,
			Environment:             db.EnvLive,
			Provider:                ingest.ProviderCustomHMAC,
			Status:                  "active",
			SigningSecretCiphertext: seal(customSourceID),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		},
		pausedSourceID: {
			SourceID:                pausedSourceID,
			TenantID:                tenantID,
			Environment:             db.EnvLive,
			Provider:                ingest.ProviderStripe,
			Status:                  "paused",
			SigningSecretCiphertext: seal(pausedSourceID),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		},
		unsupportedSourceID: {
			SourceID:                unsupportedSourceID,
			TenantID:                tenantID,
			Environment:             db.EnvLive,
			Provider:                "future_provider",
			Status:                  "active",
			SigningSecretCiphertext: seal(unsupportedSourceID),
			KeyVersion:              1,
			ReplayWindowSeconds:     300,
			Config:                  []byte(`{}`),
		},
	}

	cache, err := ingest.NewSourceCache(func(_ context.Context, id uuid.UUID) (db.SourceContext, error) {
		sc, ok := sources[id]
		if !ok {
			return db.SourceContext{}, ingest.ErrSourceNotFound
		}
		return sc, nil
	}, kr, ingest.SourceCacheOptions{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSourceCache() error = %v", err)
	}

	store := &stubStore{seen: make(map[string]uuid.UUID)}
	svc, err := ingest.NewService(cache, store, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}

	const maxBytes = 256
	srv := New(Options{
		Ingester:           svc,
		MaxIngestBodyBytes: maxBytes,
	})

	// Non-canonical whitespace preserved over the wire.
	body := []byte(`{  "id" : "evt_http_001" , "type" : "charge.succeeded" , "amount_minor" : 2500 }`)
	sig := ingest.ComputeStripeSignatureHeader(secret, now, body)

	// 1. Valid new Stripe webhook -> 202 Accepted.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(body))
	req.Header.Set("Stripe-Signature", sig)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Router.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("valid webhook status = %d (body=%s), want 202", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"status":"accepted"`) {
		t.Fatalf("unexpected 202 body: %s", rec.Body.String())
	}

	// 2. Valid new Custom HMAC webhook -> 202 Accepted.
	customBody := []byte(`{"id":"evt_custom_001","type":"ach.settled"}`)
	tsUnix := strconv.FormatInt(now.Unix(), 10)
	reqCustom := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+customSourceID.String(), bytes.NewReader(customBody))
	reqCustom.Header.Set("X-Webhook-Timestamp", tsUnix)
	reqCustom.Header.Set("X-Webhook-Signature", ingest.ComputeCustomHMACSignature(secret, tsUnix, customBody))
	recCustom := httptest.NewRecorder()
	srv.Router.ServeHTTP(recCustom, reqCustom)
	if recCustom.Code != http.StatusAccepted {
		t.Fatalf("valid custom_hmac status = %d (body=%s), want 202", recCustom.Code, recCustom.Body.String())
	}

	// 3. Duplicate delivery -> 200 OK idempotent ack.
	reqDup := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(body))
	reqDup.Header.Set("Stripe-Signature", sig)
	recDup := httptest.NewRecorder()
	srv.Router.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusOK || !strings.Contains(recDup.Body.String(), `"status":"duplicate"`) {
		t.Fatalf("duplicate webhook status=%d body=%s, want 200 duplicate", recDup.Code, recDup.Body.String())
	}

	// 4. Invalid signature & expired timestamp -> 401 Unauthorized.
	reqBadSig := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(body))
	reqBadSig.Header.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader([]byte("wrong"), now, body))
	recBadSig := httptest.NewRecorder()
	srv.Router.ServeHTTP(recBadSig, reqBadSig)
	if recBadSig.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature status = %d, want 401", recBadSig.Code)
	}

	reqExp := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(body))
	reqExp.Header.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader(secret, now.Add(-10*time.Minute), body))
	recExp := httptest.NewRecorder()
	srv.Router.ServeHTTP(recExp, reqExp)
	if recExp.Code != http.StatusUnauthorized {
		t.Fatalf("expired timestamp status = %d, want 401", recExp.Code)
	}

	// 5. Exact MaxIngestBodyBytes boundary: == 256 -> 202, == 257 -> 413.
	prefix := `{"id":"evt_exact","pad":"`
	suffix := `"}`
	exactBody := []byte(prefix + strings.Repeat("a", maxBytes-len(prefix)-len(suffix)) + suffix)
	if len(exactBody) != maxBytes {
		t.Fatalf("exactBody len = %d, want %d", len(exactBody), maxBytes)
	}
	reqExact := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(exactBody))
	reqExact.Header.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader(secret, now, exactBody))
	recExact := httptest.NewRecorder()
	srv.Router.ServeHTTP(recExact, reqExact)
	if recExact.Code != http.StatusAccepted {
		t.Fatalf("exact maxBytes body status = %d (body=%s), want 202", recExact.Code, recExact.Body.String())
	}

	overByOne := []byte(prefix + strings.Repeat("a", maxBytes-len(prefix)-len(suffix)+1) + suffix)
	reqOver := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(overByOne))
	reqOver.Header.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader(secret, now, overByOne))
	recOver := httptest.NewRecorder()
	srv.Router.ServeHTTP(recOver, reqOver)
	if recOver.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("maxBytes+1 body status = %d, want 413", recOver.Code)
	}

	// 6. Empty body, malformed JSON, trailing garbage -> 400 Bad Request.
	for _, bad := range [][]byte{nil, []byte(`not-json`), []byte(`{"id":"evt_trail"} garbage`)} {
		reqBad := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(bad))
		reqBad.Header.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader(secret, now, bad))
		recBad := httptest.NewRecorder()
		srv.Router.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("bad body %q status = %d, want 400", bad, recBad.Code)
		}
	}

	// 7. Unsupported provider -> 422; internal store error -> 500.
	reqUnsup := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+unsupportedSourceID.String(), bytes.NewReader(body))
	reqUnsup.Header.Set("Stripe-Signature", sig)
	recUnsup := httptest.NewRecorder()
	srv.Router.ServeHTTP(recUnsup, reqUnsup)
	if recUnsup.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unsupported provider status = %d, want 422", recUnsup.Code)
	}

	store.forceErr = errors.New("simulated db outage")
	bodyErr := []byte(`{"id":"evt_err_500","type":"charge.succeeded"}`)
	reqErr := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(bodyErr))
	reqErr.Header.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader(secret, now, bodyErr))
	recErr := httptest.NewRecorder()
	srv.Router.ServeHTTP(recErr, reqErr)
	store.forceErr = nil
	if recErr.Code != http.StatusInternalServerError {
		t.Fatalf("store error status = %d, want 500", recErr.Code)
	}

	// 8. Paused source -> 503 with Retry-After; unknown source -> 404; invalid UUID -> 400; unconfigured -> 503.
	reqPaused := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+pausedSourceID.String(), bytes.NewReader(body))
	reqPaused.Header.Set("Stripe-Signature", sig)
	recPaused := httptest.NewRecorder()
	srv.Router.ServeHTTP(recPaused, reqPaused)
	if recPaused.Code != http.StatusServiceUnavailable || recPaused.Header().Get("Retry-After") == "" {
		t.Fatalf("paused source status=%d retry-after=%q, want 503 with Retry-After", recPaused.Code, recPaused.Header().Get("Retry-After"))
	}

	reqMissing := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+uuid.Must(uuid.NewV7()).String(), bytes.NewReader(body))
	recMissing := httptest.NewRecorder()
	srv.Router.ServeHTTP(recMissing, reqMissing)
	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("unknown source status = %d, want 404", recMissing.Code)
	}

	reqBadID := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/not-a-uuid", bytes.NewReader(body))
	recBadID := httptest.NewRecorder()
	srv.Router.ServeHTTP(recBadID, reqBadID)
	if recBadID.Code != http.StatusBadRequest {
		t.Fatalf("invalid source_id status = %d, want 400", recBadID.Code)
	}

	unconfiguredSrv := New(Options{})
	reqUnconf := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(body))
	recUnconf := httptest.NewRecorder()
	unconfiguredSrv.Router.ServeHTTP(recUnconf, reqUnconf)
	if recUnconf.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured ingester status = %d, want 503", recUnconf.Code)
	}

	// 9. Verify POST /v1/ingest/{source_id} OpenAPI 3.1 registration, named IngestResult, 422, 500, and 503 Retry-After.
	specBytes, err := srv.OpenAPIJSON()
	if err != nil {
		t.Fatalf("OpenAPIJSON() error = %v", err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]any `json:"schemas"`
		} `json:"components"`
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Headers map[string]any `json:"headers"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(specBytes, &doc); err != nil {
		t.Fatalf("json.Unmarshal(spec) error = %v", err)
	}
	if _, ok := doc.Components.Schemas["IngestResult"]; !ok {
		t.Fatal("OpenAPI components.schemas missing named IngestResult")
	}
	op, ok := doc.Paths["/v1/ingest/{source_id}"]["post"]
	if !ok {
		t.Fatal("OpenAPI spec missing POST /v1/ingest/{source_id}")
	}
	for _, code := range []string{"200", "202", "400", "401", "404", "413", "422", "500", "503"} {
		if _, exists := op.Responses[code]; !exists {
			t.Fatalf("OpenAPI POST /v1/ingest/{source_id} missing response %s", code)
		}
	}
	if _, hasRetry := op.Responses["503"].Headers["Retry-After"]; !hasRetry {
		t.Fatal("OpenAPI 503 response missing Retry-After header")
	}
}
