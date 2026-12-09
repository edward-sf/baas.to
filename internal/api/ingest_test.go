package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/edward-sf/baas.to/internal/crypto"
	"github.com/edward-sf/baas.to/internal/db"
	"github.com/edward-sf/baas.to/internal/ingest"
)

type stubStore struct {
	seen map[string]uuid.UUID
}

func (s *stubStore) PersistWebhook(_ context.Context, params ingest.PersistParams) (ingest.PersistResult, error) {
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
	pausedSourceID := uuid.Must(uuid.NewV7())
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

	svc, err := ingest.NewService(cache, &stubStore{seen: make(map[string]uuid.UUID)}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}

	srv := New(Options{
		Ingester:           svc,
		MaxIngestBodyBytes: 256,
	})

	// Non-canonical whitespace preserved over the wire.
	body := []byte(`{  "id" : "evt_http_001" , "type" : "charge.succeeded" , "amount_minor" : 2500 }`)
	sig := ingest.ComputeStripeSignatureHeader(secret, now, body)

	// 1. Valid new webhook -> 202 Accepted.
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

	// 2. Duplicate delivery -> 200 OK idempotent ack.
	reqDup := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(body))
	reqDup.Header.Set("Stripe-Signature", sig)
	recDup := httptest.NewRecorder()
	srv.Router.ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusOK {
		t.Fatalf("duplicate webhook status = %d, want 200", recDup.Code)
	}
	if !strings.Contains(recDup.Body.String(), `"status":"duplicate"`) {
		t.Fatalf("unexpected 200 body: %s", recDup.Body.String())
	}

	// 3. Invalid signature -> 401 Unauthorized.
	reqBadSig := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(body))
	reqBadSig.Header.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader([]byte("wrong"), now, body))
	recBadSig := httptest.NewRecorder()
	srv.Router.ServeHTTP(recBadSig, reqBadSig)
	if recBadSig.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature status = %d, want 401", recBadSig.Code)
	}

	// 4. Expired timestamp -> 401 Unauthorized.
	reqExp := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(body))
	reqExp.Header.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader(secret, now.Add(-10*time.Minute), body))
	recExp := httptest.NewRecorder()
	srv.Router.ServeHTTP(recExp, reqExp)
	if recExp.Code != http.StatusUnauthorized {
		t.Fatalf("expired timestamp status = %d, want 401", recExp.Code)
	}

	// 5. Oversized payload (> 256 bytes) -> 413 Request Entity Too Large via MaxBytesReader.
	bigBody := []byte(`{"id":"evt_big","pad":"` + strings.Repeat("x", 300) + `"}`)
	reqBig := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(bigBody))
	reqBig.Header.Set("Stripe-Signature", ingest.ComputeStripeSignatureHeader(secret, now, bigBody))
	recBig := httptest.NewRecorder()
	srv.Router.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", recBig.Code)
	}

	// 6. Paused source -> 503 Service Unavailable with Retry-After.
	reqPaused := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+pausedSourceID.String(), bytes.NewReader(body))
	reqPaused.Header.Set("Stripe-Signature", sig)
	recPaused := httptest.NewRecorder()
	srv.Router.ServeHTTP(recPaused, reqPaused)
	if recPaused.Code != http.StatusServiceUnavailable || recPaused.Header().Get("Retry-After") == "" {
		t.Fatalf("paused source status=%d retry-after=%q, want 503 with Retry-After", recPaused.Code, recPaused.Header().Get("Retry-After"))
	}

	// 7. Unknown source -> 404 Not Found; invalid UUID -> 400 Bad Request.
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

	// 8. Unconfigured ingester -> 503 Service Unavailable.
	unconfiguredSrv := New(Options{})
	reqUnconf := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/ingest/"+activeSourceID.String(), bytes.NewReader(body))
	recUnconf := httptest.NewRecorder()
	unconfiguredSrv.Router.ServeHTTP(recUnconf, reqUnconf)
	if recUnconf.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured ingester status = %d, want 503", recUnconf.Code)
	}

	// 9. Verify POST /v1/ingest/{source_id} is registered in OpenAPI 3.1 output.
	specBytes, err := srv.OpenAPIJSON()
	if err != nil {
		t.Fatalf("OpenAPIJSON() error = %v", err)
	}
	var doc struct {
		Paths map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(specBytes, &doc); err != nil {
		t.Fatalf("json.Unmarshal(spec) error = %v", err)
	}
	if _, ok := doc.Paths["/v1/ingest/{source_id}"]["post"]; !ok {
		t.Fatal("OpenAPI spec missing POST /v1/ingest/{source_id}")
	}
}
