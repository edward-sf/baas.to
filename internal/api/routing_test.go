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

	"github.com/living-metal/bronze/internal/db"
	"github.com/living-metal/bronze/internal/logging"
	"github.com/living-metal/bronze/internal/routing"
)

type stubRoutingStore struct {
	lastTenant      db.TenantContext
	routes          map[uuid.UUID]routing.RouteRecord
	inUseRoutes     map[uuid.UUID]bool
	deliveries      map[uuid.UUID]routing.DeliveryAttemptRecord
	dlqs            map[uuid.UUID]routing.DeadLetterEventRecord
	encryptionReady bool
}

func (s *stubRoutingStore) CreateRoute(_ context.Context, tenantCtx db.TenantContext, params routing.CreateRouteParams) (routing.CreatedRouteRecord, error) {
	s.lastTenant = tenantCtx
	if !s.encryptionReady {
		return routing.CreatedRouteRecord{}, routing.ErrEncryptionNotConfigured
	}
	if _, err := routing.ValidateTargetURL(tenantCtx.Environment, params.TargetURL); err != nil {
		return routing.CreatedRouteRecord{}, err
	}
	id := uuid.Must(uuid.NewV7())
	now := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	rec := routing.RouteRecord{
		ID:                                id,
		TenantID:                          tenantCtx.TenantID,
		Environment:                       string(tenantCtx.Environment),
		Name:                              params.Name,
		TargetURL:                         params.TargetURL,
		Status:                            string(routing.RouteStatusActive),
		PayloadFormat:                     string(routing.PayloadFormatCanonical),
		Filter:                            params.Filter,
		Headers:                           map[string]string{},
		KeyVersion:                        1,
		MaxAttempts:                       routing.DefaultMaxAttempts,
		TimeoutMs:                         routing.DefaultTimeoutMs,
		BackoffInitialMs:                  routing.DefaultBackoffInitialMs,
		BackoffMaxMs:                      routing.DefaultBackoffMaxMs,
		CircuitBreakerEnabled:             true,
		CircuitBreakerFailureThreshold:    routing.DefaultCircuitBreakerFailureThreshold,
		CircuitBreakerOpenSeconds:         routing.DefaultCircuitBreakerOpenSeconds,
		CircuitBreakerHalfOpenMaxRequests: routing.DefaultCircuitBreakerHalfOpenMax,
		CreatedAt:                         now,
		UpdatedAt:                         now,
	}
	if params.PayloadFormat != "" {
		rec.PayloadFormat = string(params.PayloadFormat)
	}
	s.routes[id] = rec
	return routing.CreatedRouteRecord{
		RouteRecord:   rec,
		SigningSecret: "brz_sig_synthetic_onetime_secret_value_0001",
	}, nil
}

func (s *stubRoutingStore) GetRoute(_ context.Context, tenantCtx db.TenantContext, id uuid.UUID) (routing.RouteRecord, error) {
	s.lastTenant = tenantCtx
	rec, ok := s.routes[id]
	if !ok {
		return routing.RouteRecord{}, routing.ErrNotFound
	}
	return rec, nil
}

func (s *stubRoutingStore) ListRoutes(_ context.Context, tenantCtx db.TenantContext, _ routing.RouteFilter) (routing.RoutePage, error) {
	s.lastTenant = tenantCtx
	out := make([]routing.RouteRecord, 0, len(s.routes))
	for id := range s.routes {
		out = append(out, s.routes[id])
	}
	return routing.RoutePage{Data: out, HasMore: false}, nil
}

func (s *stubRoutingStore) UpdateRoute(_ context.Context, tenantCtx db.TenantContext, id uuid.UUID, params routing.UpdateRouteParams) (routing.RouteRecord, error) {
	s.lastTenant = tenantCtx
	rec, ok := s.routes[id]
	if !ok {
		return routing.RouteRecord{}, routing.ErrNotFound
	}
	if params.Name != nil {
		rec.Name = *params.Name
	}
	if params.Status != nil {
		rec.Status = string(*params.Status)
	}
	s.routes[id] = rec
	return rec, nil
}

func (s *stubRoutingStore) DeleteRoute(_ context.Context, tenantCtx db.TenantContext, id uuid.UUID) error {
	s.lastTenant = tenantCtx
	if _, ok := s.routes[id]; !ok {
		return routing.ErrNotFound
	}
	if s.inUseRoutes[id] {
		return routing.ErrRouteInUse
	}
	delete(s.routes, id)
	return nil
}

func (s *stubRoutingStore) GetDeliveryAttempt(_ context.Context, tenantCtx db.TenantContext, id uuid.UUID) (routing.DeliveryAttemptRecord, error) {
	s.lastTenant = tenantCtx
	rec, ok := s.deliveries[id]
	if !ok {
		return routing.DeliveryAttemptRecord{}, routing.ErrNotFound
	}
	return rec, nil
}

func (s *stubRoutingStore) ListDeliveryAttempts(_ context.Context, tenantCtx db.TenantContext, _ routing.DeliveryFilter) (routing.DeliveryAttemptPage, error) {
	s.lastTenant = tenantCtx
	out := make([]routing.DeliveryAttemptRecord, 0, len(s.deliveries))
	for id := range s.deliveries {
		out = append(out, s.deliveries[id])
	}
	return routing.DeliveryAttemptPage{Data: out, HasMore: false}, nil
}

func (s *stubRoutingStore) GetDeadLetterEvent(_ context.Context, tenantCtx db.TenantContext, id uuid.UUID) (routing.DeadLetterEventRecord, error) {
	s.lastTenant = tenantCtx
	rec, ok := s.dlqs[id]
	if !ok {
		return routing.DeadLetterEventRecord{}, routing.ErrNotFound
	}
	return rec, nil
}

func (s *stubRoutingStore) ListDeadLetterEvents(_ context.Context, tenantCtx db.TenantContext, _ routing.DLQFilter) (routing.DeadLetterEventPage, error) {
	s.lastTenant = tenantCtx
	out := make([]routing.DeadLetterEventRecord, 0, len(s.dlqs))
	for id := range s.dlqs {
		out = append(out, s.dlqs[id])
	}
	return routing.DeadLetterEventPage{Data: out, HasMore: false}, nil
}

func TestRoutingDeliveriesAndDLQEndpointsAuthScopesAndCRUD(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger, err := logging.New(&logBuf, "info", "json")
	if err != nil {
		t.Fatalf("logging.New() error = %v", err)
	}

	tenantID := uuid.Must(uuid.NewV7())
	attemptID := uuid.Must(uuid.NewV7())
	dlqID := uuid.Must(uuid.NewV7())
	evID := uuid.Must(uuid.NewV7())
	inUseRouteID := uuid.Must(uuid.NewV7())
	now := time.Date(2025, 6, 1, 12, 0, 0, 0, time.UTC)
	http200 := int32(200)
	http500 := int32(500)

	readToken := "brz_live_synrtread_syntheticsecretreadtokenval"
	adminToken := "brz_live_synrtadm_syntheticsecretadmintokenval"
	ingestToken := "brz_live_synrting_syntheticsecretingesttokenvl"

	store := &stubRoutingStore{
		encryptionReady: true,
		routes: map[uuid.UUID]routing.RouteRecord{
			inUseRouteID: {
				ID:            inUseRouteID,
				TenantID:      tenantID,
				Environment:   string(db.EnvLive),
				Name:          "Primary Sink",
				TargetURL:     "https://hooks.example.com/primary",
				Status:        "active",
				PayloadFormat: "canonical",
				Headers:       map[string]string{},
				KeyVersion:    1,
				CreatedAt:     now,
				UpdatedAt:     now,
			},
		},
		inUseRoutes: map[uuid.UUID]bool{inUseRouteID: true},
		deliveries: map[uuid.UUID]routing.DeliveryAttemptRecord{
			attemptID: {
				ID:               attemptID,
				CreatedAt:        now,
				TenantID:         tenantID,
				Environment:      string(db.EnvLive),
				RouteID:          inUseRouteID,
				CanonicalEventID: evID,
				DeliveryID:       uuid.Must(uuid.NewV7()),
				IdempotencyKey:   "brz_idem_1",
				AttemptNumber:    1,
				Status:           "succeeded",
				HTTPStatus:       &http200,
				LatencyMs:        42,
			},
		},
		dlqs: map[uuid.UUID]routing.DeadLetterEventRecord{
			dlqID: {
				ID:               dlqID,
				TenantID:         tenantID,
				Environment:      string(db.EnvLive),
				RouteID:          inUseRouteID,
				CanonicalEventID: evID,
				Reason:           "max_attempts_exhausted",
				Status:           "open",
				AttemptCount:     8,
				LastHTTPStatus:   &http500,
				LastError:        "upstream 500",
				CreatedAt:        now,
				UpdatedAt:        now,
			},
		},
	}

	srv := New(Options{
		Logger: logger,
		Authenticator: stubAuth{
			keys: map[string]db.AuthenticatedAPIKey{
				readToken:   {APIKeyID: uuid.Must(uuid.NewV7()), TenantID: tenantID, Environment: db.EnvLive, Scopes: []string{"read"}},
				adminToken:  {APIKeyID: uuid.Must(uuid.NewV7()), TenantID: tenantID, Environment: db.EnvLive, Scopes: []string{"admin"}},
				ingestToken: {APIKeyID: uuid.Must(uuid.NewV7()), TenantID: tenantID, Environment: db.EnvLive, Scopes: []string{"ingest"}},
			},
		},
		Routing: store,
	})

	doReq := func(method, path, token, body string) *httptest.ResponseRecorder {
		var bodyReader *strings.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		} else {
			bodyReader = strings.NewReader("")
		}
		req := httptest.NewRequestWithContext(t.Context(), method, path, bodyReader)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		srv.Router.ServeHTTP(rec, req)
		return rec
	}

	// 1. Auth runs BEFORE Huma 422 validation on all routing, delivery, and DLQ endpoints.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/v1/routes/not-a-uuid"},
		{http.MethodPost, "/v1/routes"},
		{http.MethodPatch, "/v1/routes/not-a-uuid"},
		{http.MethodDelete, "/v1/routes/not-a-uuid"},
		{http.MethodGet, "/v1/deliveries/not-a-uuid"},
		{http.MethodGet, "/v1/deliveries?status=bogus"},
		{http.MethodGet, "/v1/dlq/not-a-uuid"},
		{http.MethodGet, "/v1/dlq?reason=bogus"},
	} {
		rec := doReq(tc.method, tc.path, "", "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s status = %d, want 401 before Huma validation", tc.method, tc.path, rec.Code)
		}
	}

	// 2. Scope checks: read-only key can GET but is rejected with 403 on POST/PATCH/DELETE /v1/routes;
	//    ingest-only key is rejected with 403 on GET /v1/routes, /v1/deliveries, /v1/dlq.
	if rec := doReq(http.MethodPost, "/v1/routes", readToken, `{"name":"X","target_url":"https://hooks.example.com/x"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("read key POST /v1/routes status = %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodPatch, "/v1/routes/"+inUseRouteID.String(), readToken, `{"status":"paused"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("read key PATCH /v1/routes/{id} status = %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/v1/routes/"+inUseRouteID.String(), readToken, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("read key DELETE /v1/routes/{id} status = %d, want 403", rec.Code)
	}
	for _, path := range []string{"/v1/routes", "/v1/deliveries", "/v1/dlq"} {
		if rec := doReq(http.MethodGet, path, ingestToken, ""); rec.Code != http.StatusForbidden {
			t.Fatalf("ingest key GET %s status = %d, want 403", path, rec.Code)
		}
	}

	// 3. Full route CRUD with admin key + read endpoints with read key.
	createRec := doReq(http.MethodPost, "/v1/routes", adminToken, `{"name":"Billing Hook","target_url":"https://hooks.example.com/billing","payload_format":"both"}`)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/routes status = %d, body = %s", createRec.Code, createRec.Body.String())
	}
	var created routing.CreatedRouteRecord
	if uErr := json.Unmarshal(createRec.Body.Bytes(), &created); uErr != nil {
		t.Fatalf("unmarshal CreatedRouteRecord: %v", uErr)
	}
	if created.SigningSecret == "" || created.PayloadFormat != "both" {
		t.Fatalf("unexpected CreatedRouteRecord: %+v", created)
	}

	if rec := doReq(http.MethodGet, "/v1/routes?status=active&payload_format=both", readToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/routes status = %d", rec.Code)
	}
	getRec := doReq(http.MethodGet, "/v1/routes/"+created.ID.String(), readToken, "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/routes/{id} status = %d", getRec.Code)
	}
	if strings.Contains(getRec.Body.String(), "signing_secret") {
		t.Fatalf("GET /v1/routes/{id} must never expose signing_secret: %s", getRec.Body.String())
	}

	patchRec := doReq(http.MethodPatch, "/v1/routes/"+created.ID.String(), adminToken, `{"status":"paused","name":"Billing Hook v2"}`)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/routes/{id} status = %d, body = %s", patchRec.Code, patchRec.Body.String())
	}

	// DELETE unused route -> 204; DELETE in-use route -> 409 Conflict; DELETE missing -> 404.
	if rec := doReq(http.MethodDelete, "/v1/routes/"+created.ID.String(), adminToken, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE unused route status = %d, want 204", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/v1/routes/"+inUseRouteID.String(), adminToken, ""); rec.Code != http.StatusConflict {
		t.Fatalf("DELETE in-use route status = %d, want 409", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/v1/routes/"+uuid.Must(uuid.NewV7()).String(), adminToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing route status = %d, want 404", rec.Code)
	}

	// 4. Delivery attempts & DLQ read endpoints + date range validation + non-GET scope enforcement.
	if rec := doReq(http.MethodGet, "/v1/deliveries?route_id="+inUseRouteID.String()+"&status=succeeded", readToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/deliveries status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/v1/deliveries?from=2025-07-01T00:00:00Z&to=2025-06-01T00:00:00Z", readToken, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("GET /v1/deliveries from>to status = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/v1/deliveries/"+attemptID.String(), readToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/deliveries/{id} status = %d", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/v1/dlq?route_id="+inUseRouteID.String()+"&status=open&reason=max_attempts_exhausted", readToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/dlq status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/v1/dlq?from=2025-07-01T00:00:00Z&to=2025-06-01T00:00:00Z", readToken, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("GET /v1/dlq from>to status = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/v1/dlq/"+dlqID.String(), readToken, ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/dlq/{id} status = %d", rec.Code)
	}
	// Non-GET on /v1/dlq requires replay (or admin) scope; read-only key must get 403 before 405!
	if rec := doReq(http.MethodPost, "/v1/dlq", readToken, `{}`); rec.Code != http.StatusForbidden {
		t.Fatalf("read key POST /v1/dlq status = %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/v1/deliveries", readToken, `{}`); rec.Code != http.StatusForbidden {
		t.Fatalf("read key POST /v1/deliveries status = %d, want 403", rec.Code)
	}

	// 4b. Zero-float filter enforcement (100.5 -> 422) and exact >2^53 int64 preservation + caller-supplied signing_secret.
	if rec := doReq(http.MethodPost, "/v1/routes", adminToken, `{"name":"FloatBad","target_url":"https://hooks.example.com/f","filter":{"min_amount_minor":100.5}}`); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("float min_amount_minor status = %d, want 422 (body=%s)", rec.Code, rec.Body.String())
	}
	callerSecret := "brz_sig_custom_caller_supplied_secret_123456"
	bigIntRec := doReq(http.MethodPost, "/v1/routes", adminToken, `{"name":"BigInt","target_url":"https://hooks.example.com/big","signing_secret":"`+callerSecret+`","filter":{"min_amount_minor":9007199254740993}}`)
	if bigIntRec.Code != http.StatusCreated {
		t.Fatalf("POST >2^53 int64 filter status = %d, body = %s", bigIntRec.Code, bigIntRec.Body.String())
	}
	var bigCreated routing.CreatedRouteRecord
	if uErr := json.Unmarshal(bigIntRec.Body.Bytes(), &bigCreated); uErr != nil {
		t.Fatalf("unmarshal bigCreated: %v", uErr)
	}
	if bigCreated.Filter.MinAmountMinor == nil || *bigCreated.Filter.MinAmountMinor != 9007199254740993 {
		t.Fatalf("lost >2^53 int64 precision on filter.min_amount_minor: %+v", bigCreated.Filter.MinAmountMinor)
	}

	// 4c. Oversized >64 KiB body on POST /v1/routes returns 413 Payload Too Large.
	oversized := `{"name":"Big","target_url":"https://hooks.example.com/big","headers":{"X-Pad":"` + strings.Repeat("a", 70*1024) + `"}}`
	if rec := doReq(http.MethodPost, "/v1/routes", adminToken, oversized); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST /v1/routes status = %d, want 413", rec.Code)
	}

	// 5. Missing keyring fails closed with 503 on POST /v1/routes.
	store.encryptionReady = false
	if rec := doReq(http.MethodPost, "/v1/routes", adminToken, `{"name":"NoKey","target_url":"https://hooks.example.com/nk"}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("POST /v1/routes without encryption keyring status = %d, want 503", rec.Code)
	}

	// 6. Verify tokens, signing secrets, and CreateRouteRequestBody redaction never leak secrets.
	reqBody := CreateRouteRequestBody{Name: "Redact", TargetURL: "https://hooks.example.com/r", SigningSecret: callerSecret}
	logger.Info("redaction check", "req", reqBody)
	logs := logBuf.String()
	for _, out := range []string{logs, reqBody.String(), reqBody.GoString()} {
		for _, secret := range []string{readToken, adminToken, ingestToken, created.SigningSecret, callerSecret} {
			if strings.Contains(out, secret) {
				t.Fatalf("secret %q leaked into output: %s", secret, out)
			}
		}
	}
}
