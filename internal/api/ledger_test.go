package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/ledger"
	"github.com/living-metal/bronze/internal/logging"
)

type stubAuth struct {
	keys      map[string]db.AuthenticatedAPIKey
	returnErr error
}

func (s stubAuth) Authenticate(_ context.Context, rawToken string) (db.AuthenticatedAPIKey, error) {
	if s.returnErr != nil {
		return db.AuthenticatedAPIKey{}, s.returnErr
	}
	k, ok := s.keys[rawToken]
	if !ok {
		return db.AuthenticatedAPIKey{}, ErrUnauthorized
	}
	return k, nil
}

type stubLedgerStore struct {
	lastTenant      db.TenantContext
	lastEventFilter ledger.EventFilter
	lastTxFilter    ledger.TransactionFilter
	events          map[uuid.UUID]ledger.CanonicalEventRecord
	txs             map[uuid.UUID]ledger.TransactionRecord
	entries         map[uuid.UUID][]ledger.EntryRecord
}

func (s *stubLedgerStore) ListCanonicalEvents(_ context.Context, tenantCtx db.TenantContext, filter ledger.EventFilter) (ledger.EventPage, error) {
	s.lastTenant = tenantCtx
	s.lastEventFilter = filter
	items := make([]ledger.CanonicalEventRecord, 0, len(s.events))
	for id := range s.events {
		items = append(items, s.events[id])
	}
	return ledger.EventPage{Data: items, HasMore: false}, nil
}

func (s *stubLedgerStore) GetCanonicalEvent(_ context.Context, tenantCtx db.TenantContext, id uuid.UUID) (ledger.CanonicalEventRecord, error) {
	s.lastTenant = tenantCtx
	ev, ok := s.events[id]
	if !ok {
		return ledger.CanonicalEventRecord{}, ledger.ErrNotFound
	}
	return ev, nil
}

func (s *stubLedgerStore) ListTransactions(_ context.Context, tenantCtx db.TenantContext, filter ledger.TransactionFilter) (ledger.TransactionPage, error) {
	s.lastTenant = tenantCtx
	s.lastTxFilter = filter
	items := make([]ledger.TransactionRecord, 0, len(s.txs))
	for id := range s.txs {
		items = append(items, s.txs[id])
	}
	return ledger.TransactionPage{Data: items, HasMore: false}, nil
}

func (s *stubLedgerStore) GetTransaction(_ context.Context, tenantCtx db.TenantContext, id uuid.UUID) (ledger.TransactionRecord, error) {
	s.lastTenant = tenantCtx
	tx, ok := s.txs[id]
	if !ok {
		return ledger.TransactionRecord{}, ledger.ErrNotFound
	}
	return tx, nil
}

func (s *stubLedgerStore) ListTransactionEntries(_ context.Context, tenantCtx db.TenantContext, txID uuid.UUID, _ ledger.PageParams) (ledger.EntryPage, error) {
	s.lastTenant = tenantCtx
	if _, ok := s.txs[txID]; !ok {
		return ledger.EntryPage{}, ledger.ErrNotFound
	}
	return ledger.EntryPage{Data: s.entries[txID], HasMore: false}, nil
}

func TestLedgerQueryEndpointsAuthValidationAndResponses(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}

	tenantID := uuid.Must(uuid.NewV7())
	sourceID := uuid.Must(uuid.NewV7())
	eventID := uuid.Must(uuid.NewV7())
	txID := uuid.Must(uuid.NewV7())
	entryID := uuid.Must(uuid.NewV7())
	now := time.Date(2025, 4, 1, 12, 0, 0, 0, time.UTC)

	readToken := "brz_live_syn12345_syntheticsecretreadtokenvalue"
	adminToken := "brz_live_synadmin_syntheticsecretadmintokenval"
	ingestOnlyToken := "brz_live_syn67890_syntheticsecretingestonlytoken"

	store := &stubLedgerStore{
		events: map[uuid.UUID]ledger.CanonicalEventRecord{
			eventID: {
				ID:                eventID,
				TenantID:          tenantID,
				Environment:       string(db.EnvLive),
				SourceID:          sourceID,
				RawEventID:        uuid.Must(uuid.NewV7()),
				RawEventCreatedAt: now,
				Provider:          "stripe",
				ProviderEventType: "payment_intent.succeeded",
				ExternalEventID:   "evt_syn_api_1",
				EventType:         "payment.succeeded",
				ExternalObjectID:  "pi_syn_api_1",
				OccurredAt:        now,
				Data:              ledger.JSONObject(`{"amount_minor":2500}`),
				Metadata:          ledger.JSONObject(`{}`),
				CreatedAt:         now,
			},
		},
		txs: map[uuid.UUID]ledger.TransactionRecord{
			txID: {
				ID:                   txID,
				TenantID:             tenantID,
				Environment:          string(db.EnvLive),
				SourceID:             sourceID,
				Provider:             "stripe",
				ExternalObjectID:     "pi_syn_api_1",
				Direction:            "credit",
				AmountMinor:          2500,
				Currency:             "USD",
				Status:               "settled",
				RefundedAmountMinor:  500,
				DisputedAmountMinor:  0,
				LastCanonicalEventID: eventID,
				FirstOccurredAt:      now,
				LastOccurredAt:       now,
				Metadata:             ledger.JSONObject(`{}`),
				CreatedAt:            now,
				UpdatedAt:            now,
			},
		},
		entries: map[uuid.UUID][]ledger.EntryRecord{
			txID: {
				{
					ID:               entryID,
					TenantID:         tenantID,
					Environment:      string(db.EnvLive),
					SourceID:         sourceID,
					CanonicalEventID: eventID,
					ExternalObjectID: "pi_syn_api_1",
					EntryType:        "settlement",
					Direction:        "credit",
					AmountMinor:      2500,
					Currency:         "USD",
					Status:           "settled",
					OccurredAt:       now,
					Metadata:         ledger.JSONObject(`{}`),
					CreatedAt:        now,
				},
			},
		},
	}

	srv := New(Options{
		Logger: logger,
		Authenticator: stubAuth{
			keys: map[string]db.AuthenticatedAPIKey{
				readToken: {
					APIKeyID:    uuid.Must(uuid.NewV7()),
					TenantID:    tenantID,
					Environment: db.EnvLive,
					Scopes:      []string{"read"},
				},
				adminToken: {
					APIKeyID:    uuid.Must(uuid.NewV7()),
					TenantID:    tenantID,
					Environment: db.EnvLive,
					Scopes:      []string{"admin"},
				},
				ingestOnlyToken: {
					APIKeyID:    uuid.Must(uuid.NewV7()),
					TenantID:    tenantID,
					Environment: db.EnvLive,
					Scopes:      []string{"ingest"},
				},
			},
		},
		Ledger: store,
	})

	doReq := func(path, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		return rec
	}

	// 1. Auth failures: missing token -> 401, unknown token -> 401, ingest-only scope -> 403.
	if r := doReq("/v1/events", ""); r.Code != http.StatusUnauthorized || r.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("missing auth status = %d, www-auth = %q, want 401 with WWW-Authenticate", r.Code, r.Header().Get("WWW-Authenticate"))
	}
	if r := doReq("/v1/events", "brz_live_unknown_secretvalue1234"); r.Code != http.StatusUnauthorized {
		t.Fatalf("unknown key status = %d, want 401", r.Code)
	}
	if r := doReq("/v1/transactions", ingestOnlyToken); r.Code != http.StatusForbidden {
		t.Fatalf("ingest-only key status = %d, want 403", r.Code)
	}

	// 1b. Auth MUST execute BEFORE Huma 422 schema validation on malformed path/query parameters.
	for _, malformedPath := range []string{
		"/v1/events/not-a-uuid",
		"/v1/events?limit=999",
		"/v1/transactions?status=bogus",
		"/v1/transactions/not-a-uuid",
		"/v1/transactions/not-a-uuid/entries?limit=0",
	} {
		rec := doReq(malformedPath, "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s status = %d, want 401 before Huma 422 validation (body=%s)", malformedPath, rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/problem+json") {
			t.Fatalf("unauthenticated GET %s Content-Type = %q, want application/problem+json", malformedPath, ct)
		}
	}

	// 1c. Admin scope satisfies read access.
	if r := doReq("/v1/events", adminToken); r.Code != http.StatusOK {
		t.Fatalf("admin-scope GET /v1/events status = %d, want 200", r.Code)
	}

	// 2. Valid GET /v1/events with filters + GET /v1/events/{id} + 404.
	evListRec := doReq("/v1/events?provider=stripe&event_type=payment.succeeded&external_object_id=pi_syn_api_1&from=2025-01-01T00:00:00Z&to=2025-12-31T23:59:59Z&limit=20", readToken)
	if evListRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/events status = %d, body = %s", evListRec.Code, evListRec.Body.String())
	}
	if store.lastTenant.TenantID != tenantID || store.lastTenant.Environment != db.EnvLive {
		t.Fatalf("unexpected tenant context: %+v", store.lastTenant)
	}
	if store.lastEventFilter.Provider == nil || *store.lastEventFilter.Provider != "stripe" || store.lastEventFilter.Limit != 20 {
		t.Fatalf("unexpected event filter: %+v", store.lastEventFilter)
	}

	if evRec := doReq("/v1/events/"+eventID.String(), readToken); evRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/events/{id} status = %d, body = %s", evRec.Code, evRec.Body.String())
	}
	if missingEvRec := doReq("/v1/events/"+uuid.Must(uuid.NewV7()).String(), readToken); missingEvRec.Code != http.StatusNotFound {
		t.Fatalf("GET /v1/events/{missing} status = %d, want 404", missingEvRec.Code)
	}

	// 3. Valid GET /v1/transactions (lowercase currency normalized to USD), GET /v1/transactions/{id}, GET /v1/transactions/{id}/entries.
	txListRec := doReq("/v1/transactions?provider=stripe&status=settled&currency=usd&external_object_id=pi_syn_api_1", readToken)
	if txListRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/transactions status = %d, body = %s", txListRec.Code, txListRec.Body.String())
	}
	if store.lastTxFilter.Currency == nil || *store.lastTxFilter.Currency != "USD" {
		t.Fatalf("expected normalized currency USD, got %+v", store.lastTxFilter.Currency)
	}

	if txRec := doReq("/v1/transactions/"+txID.String(), readToken); txRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/transactions/{id} status = %d, body = %s", txRec.Code, txRec.Body.String())
	}
	if entRec := doReq("/v1/transactions/"+txID.String()+"/entries?limit=10", readToken); entRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/transactions/{id}/entries status = %d, body = %s", entRec.Code, entRec.Body.String())
	}
	if missingEntRec := doReq("/v1/transactions/"+uuid.Must(uuid.NewV7()).String()+"/entries", readToken); missingEntRec.Code != http.StatusNotFound {
		t.Fatalf("GET /v1/transactions/{missing}/entries status = %d, want 404", missingEntRec.Code)
	}

	// 4. Filter/cursor/date-range semantic validation errors return 400; schema violations return 422 once authenticated.
	for _, badPath := range []string{
		"/v1/events?provider=BAD_SLUG",
		"/v1/events?event_type=NOTVALID",
		"/v1/events?cursor=invalid-cursor!!!",
		"/v1/events?from=2025-05-01T00:00:00Z&to=2025-01-01T00:00:00Z",
		"/v1/transactions?currency=ZZZ",
		"/v1/transactions/" + txID.String() + "/entries?cursor=bad!!!",
	} {
		if badRec := doReq(badPath, readToken); badRec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s status = %d, want 400 (body=%s)", badPath, badRec.Code, badRec.Body.String())
		}
	}
	if rec422 := doReq("/v1/events/not-a-uuid", readToken); rec422.Code != http.StatusUnprocessableEntity {
		t.Fatalf("authenticated GET /v1/events/not-a-uuid status = %d, want 422", rec422.Code)
	}

	// 5. Unconfigured authenticator fails closed with 503 even on malformed paths; auth DB error returns 500.
	unconfigured := New(Options{Logger: logger})
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/events/not-a-uuid", nil)
	req.Header.Set("Authorization", "Bearer "+readToken)
	rec503 := httptest.NewRecorder()
	unconfigured.Router.ServeHTTP(rec503, req)
	if rec503.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured GET /v1/events/not-a-uuid status = %d, want 503", rec503.Code)
	}

	errAuthSrv := New(Options{
		Logger:        logger,
		Authenticator: stubAuth{returnErr: errors.New("db unavailable")},
		Ledger:        store,
	})
	req500 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/events", nil)
	req500.Header.Set("Authorization", "Bearer "+readToken)
	rec500 := httptest.NewRecorder()
	errAuthSrv.Router.ServeHTTP(rec500, req500)
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("auth DB error status = %d, want 500", rec500.Code)
	}

	// 6. Verify bearer tokens never leak into structured logs.
	logs := logBuf.String()
	for _, secretTok := range []string{readToken, adminToken, ingestOnlyToken, "syntheticsecretreadtokenvalue"} {
		if strings.Contains(logs, secretTok) {
			t.Fatalf("API key token %q leaked into structured logs: %s", secretTok, logs)
		}
	}
}

func TestParseBearerTokenEdgeCases(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		header string
		want   string
		ok     bool
	}{
		{header: "Bearer tok123", want: "tok123", ok: true},
		{header: "bearer   tok123  ", want: "tok123", ok: true},
		{header: "BEARER brz_live_abc_def", want: "brz_live_abc_def", ok: true},
		{header: "", want: "", ok: false},
		{header: "Bearer ", want: "", ok: false},
		{header: "Basic dXNlcjpwYXNz", want: "", ok: false},
		{header: "Bearer two parts", want: "", ok: false},
		{header: "Bearer tok\twith\ttab", want: "", ok: false},
		{header: "Bearer tok\r\nnewline", want: "", ok: false},
	} {
		got, ok := parseBearerToken(tc.header)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("parseBearerToken(%q) = (%q, %v), want (%q, %v)", tc.header, got, ok, tc.want, tc.ok)
		}
	}
}
