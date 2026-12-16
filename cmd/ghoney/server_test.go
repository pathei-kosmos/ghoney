package main

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

// Build credential hashes the same way as configuration loading
func testAdminCredentials(username, password string) adminCredentials {
	return adminCredentials{
		enabled:      true,
		usernameHash: sha256.Sum256([]byte(username)),
		passwordHash: sha256.Sum256([]byte(password)),
	}
}

// Keep public and admin routes on separate handlers
func TestAdministrativeSurfaceIsSeparate(t *testing.T) {
	instance := newTestApp(t)
	adminRequest := httptest.NewRequest(http.MethodGet, "http://example.test/admin", nil)
	adminResponse := httptest.NewRecorder()
	instance.publicHandler().ServeHTTP(adminResponse, adminRequest)
	if adminResponse.Code != http.StatusOK {
		t.Fatalf("public decoy status = %d, want %d", adminResponse.Code, http.StatusOK)
	}

	dashboardRequest := httptest.NewRequest(http.MethodGet, "http://example.test/dashboard", nil)
	dashboardResponse := httptest.NewRecorder()
	instance.adminHandler(adminCredentials{}).ServeHTTP(dashboardResponse, dashboardRequest)
	if dashboardResponse.Code != http.StatusOK {
		t.Fatalf("admin dashboard status = %d, want %d", dashboardResponse.Code, http.StatusOK)
	}

	decoyOnAdminRequest := httptest.NewRequest(http.MethodGet, "http://example.test/admin", nil)
	decoyOnAdminResponse := httptest.NewRecorder()
	instance.adminHandler(adminCredentials{}).ServeHTTP(decoyOnAdminResponse, decoyOnAdminRequest)
	if decoyOnAdminResponse.Code != http.StatusNotFound {
		t.Fatalf("decoy on admin status = %d, want %d", decoyOnAdminResponse.Code, http.StatusNotFound)
	}
}

// Keep inline script execution out of the CSP
func TestSecurityHeadersRejectInlineScripts(t *testing.T) {
	instance := newTestApp(t)
	request := httptest.NewRequest(http.MethodGet, "http://example.test/health", nil)
	response := httptest.NewRecorder()
	instance.adminHandler(adminCredentials{}).ServeHTTP(response, request)

	policy := response.Header().Get("Content-Security-Policy")
	if strings.Contains(policy, "unsafe-inline") {
		t.Fatalf("CSP unexpectedly permits inline content: %q", policy)
	}
	if !strings.Contains(policy, "object-src 'none'") || !strings.Contains(policy, "frame-ancestors 'none'") {
		t.Fatalf("CSP is missing required isolation directives: %q", policy)
	}
}

// Make sure authentication never returns credentials
func TestAPIV1AuthAlwaysRejects(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut} {
		t.Run(method, func(t *testing.T) {
			instance := newTestApp(t)
			request := httptest.NewRequest(method, "http://example.test/api/v1/auth", strings.NewReader("username=admin&password=secret"))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response := httptest.NewRecorder()
			instance.publicHandler().ServeHTTP(response, request)

			if response.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusUnauthorized)
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
			}
			var payload map[string]string
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode auth response: %v", err)
			}
			if _, exists := payload["token"]; exists {
				t.Fatal("authentication response unexpectedly contains a token")
			}
		})
	}
}

// Keep confidence in the dashboard API
func TestDashboardJSONIncludesConfidence(t *testing.T) {
	instance := newTestApp(t)
	logTestEvent(instance, "XSS", confidenceMedium)
	request := httptest.NewRequest(http.MethodGet, "http://example.test/api/dashboard-data", nil)
	response := httptest.NewRecorder()
	instance.handleDashboardData(response, request)

	var entries []LogEntry
	if err := json.Unmarshal(response.Body.Bytes(), &entries); err != nil {
		t.Fatalf("decode dashboard response: %v", err)
	}
	if len(entries) != 1 || entries[0].Confidence != confidenceMedium {
		t.Fatalf("dashboard entries = %+v, want one medium-confidence event", entries)
	}
	if version := response.Header().Get("X-Ghoney-Version"); version != dashboardVersion() {
		t.Fatalf("dashboard version = %q, want %q", version, dashboardVersion())
	}
}

// Keep unknown path scans visible as weak dashboard activity
func TestNotFoundAppearsInDashboardData(t *testing.T) {
	instance := newTestApp(t)
	request := httptest.NewRequest(http.MethodGet, "http://example.test/actuator/heapdump", nil)
	response := httptest.NewRecorder()
	instance.publicHandler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNotFound)
	}

	dashboardRequest := httptest.NewRequest(http.MethodGet, "http://example.test/api/dashboard-data", nil)
	dashboardResponse := httptest.NewRecorder()
	instance.handleDashboardData(dashboardResponse, dashboardRequest)
	var entries []LogEntry
	if err := json.Unmarshal(dashboardResponse.Body.Bytes(), &entries); err != nil {
		t.Fatalf("decode dashboard response: %v", err)
	}
	if len(entries) != 1 || entries[0].AttackType != "NotFound" || entries[0].Confidence != "" {
		t.Fatalf("dashboard entries = %+v, want one weak NotFound event", entries)
	}
}

// Check Basic Auth on every admin resource
func TestAdminBasicAuthProtectsOperationalRoutes(t *testing.T) {
	instance := newTestApp(t)
	credentials := testAdminCredentials("operator", "correct horse battery staple")
	handler := instance.adminHandler(credentials)
	protected := []string{"/dashboard", "/static/style.css", "/static/app.js", "/api/dashboard-data", "/metrics"}

	for _, path := range protected {
		t.Run(path, func(t *testing.T) {
			for _, attempt := range []struct {
				name       string
				username   string
				password   string
				wantStatus int
			}{
				{name: "absent", wantStatus: http.StatusUnauthorized},
				{name: "invalid password", username: "operator", password: "incorrect password", wantStatus: http.StatusUnauthorized},
				{name: "invalid username", username: "intruder", password: "correct horse battery staple", wantStatus: http.StatusUnauthorized},
				{name: "valid", username: "operator", password: "correct horse battery staple", wantStatus: http.StatusOK},
			} {
				t.Run(attempt.name, func(t *testing.T) {
					request := httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
					if attempt.username != "" {
						request.SetBasicAuth(attempt.username, attempt.password)
					}
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, request)
					if response.Code != attempt.wantStatus {
						t.Fatalf("status = %d, want %d", response.Code, attempt.wantStatus)
					}
				})
			}
		})
	}

	// Keep health checks available without credentials
	request := httptest.NewRequest(http.MethodGet, "http://example.test/health", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("public health status = %d, want %d", response.Code, http.StatusOK)
	}
}

// Inspect authentication payloads even when access is rejected
func TestAPIV1AuthStillInspectsPayload(t *testing.T) {
	instance := newTestApp(t)
	request := httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/auth", strings.NewReader("username=' OR 1=1 --&password=x"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	instance.publicHandler().ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	entries := instance.recentLogsSnapshot()
	if len(entries) != 1 || entries[0].AttackType != "SQL Injection" || entries[0].Confidence != confidenceHigh {
		t.Fatalf("login payload telemetry = %+v, want one high-confidence SQL event", entries)
	}
}

// Serve one consistent fake deploy token across requests to /.git/config
func TestGitConfigReturnsStableTokenPerProcess(t *testing.T) {
	instance := newTestApp(t)
	handler := instance.publicHandler()

	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "http://example.test/.git/config", nil))
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "http://example.test/.git/config", nil))

	if first.Code != http.StatusOK || second.Code != http.StatusOK {
		t.Fatalf("statuses = %d, %d, want 200", first.Code, second.Code)
	}
	if !strings.Contains(first.Body.String(), "# CI_DEPLOY_TOKEN = glpat-") {
		t.Fatalf("missing fake token in %q", first.Body.String())
	}
	if first.Body.String() != second.Body.String() {
		t.Fatalf("git config token changed across requests")
	}
}

// Reject unsupported methods on read-only public and admin routes with Allow: GET, HEAD
func TestReadOnlyRoutesReturnMethodNotAllowed(t *testing.T) {
	instance := newTestApp(t)
	public := instance.publicHandler()
	admin := instance.adminHandler(adminCredentials{})

	routes := []struct {
		handler http.Handler
		path    string
	}{
		{handler: public, path: "/admin"},
		{handler: public, path: "/.git/config"},
		{handler: public, path: "/static/admin.css"},
		{handler: public, path: "/static/admin-login.js"},
		{handler: admin, path: "/dashboard"},
		{handler: admin, path: "/static/style.css"},
		{handler: admin, path: "/static/app.js"},
		{handler: admin, path: "/api/dashboard-data"},
		{handler: admin, path: "/health"},
	}

	for _, route := range routes {
		t.Run(route.path, func(t *testing.T) {
			postResp := httptest.NewRecorder()
			route.handler.ServeHTTP(postResp, httptest.NewRequest(http.MethodPost, "http://example.test"+route.path, nil))
			if postResp.Code != http.StatusMethodNotAllowed {
				t.Fatalf("POST status = %d, want %d", postResp.Code, http.StatusMethodNotAllowed)
			}
			if allow := postResp.Header().Get("Allow"); allow != "GET, HEAD" {
				t.Fatalf("Allow = %q, want %q", allow, "GET, HEAD")
			}

			headResp := httptest.NewRecorder()
			route.handler.ServeHTTP(headResp, httptest.NewRequest(http.MethodHead, "http://example.test"+route.path, nil))
			if headResp.Code != http.StatusOK {
				t.Fatalf("HEAD status = %d, want %d", headResp.Code, http.StatusOK)
			}
		})
	}
}

// Resolve client IP from X-Forwarded-For only along trusted proxy hops
func TestTrustedProxyClientIPResolution(t *testing.T) {
	proxyNet := netip.MustParsePrefix("10.0.0.0/8")
	loopback := netip.MustParsePrefix("127.0.0.1/32")

	tests := []struct {
		name       string
		proxies    []netip.Prefix
		remoteAddr string
		xff        []string
		wantIP     string
	}{
		{
			name:       "no trusted proxies ignores XFF",
			remoteAddr: "10.0.0.5:1234",
			xff:        []string{"203.0.113.9"},
			wantIP:     "10.0.0.5",
		},
		{
			name:       "untrusted peer ignores XFF",
			proxies:    []netip.Prefix{proxyNet},
			remoteAddr: "198.51.100.7:1234",
			xff:        []string{"203.0.113.9"},
			wantIP:     "198.51.100.7",
		},
		{
			name:       "trusted proxy strips right-most trusted hops",
			proxies:    []netip.Prefix{proxyNet, loopback},
			remoteAddr: "10.0.0.5:1234",
			xff:        []string{"198.51.100.2, 203.0.113.9, 10.0.0.2"},
			wantIP:     "203.0.113.9",
		},
		{
			name:       "multiple XFF header lines are walked right to left",
			proxies:    []netip.Prefix{proxyNet},
			remoteAddr: "10.0.0.5:1234",
			xff:        []string{"203.0.113.9", "10.0.0.2"},
			wantIP:     "203.0.113.9",
		},
		{
			name:       "malformed hop fails closed to last trusted hop",
			proxies:    []netip.Prefix{proxyNet},
			remoteAddr: "10.0.0.5:1234",
			xff:        []string{"203.0.113.9, not-an-ip, 10.0.0.2"},
			wantIP:     "10.0.0.2",
		},
		{
			name:       "all hops trusted returns left-most trusted hop",
			proxies:    []netip.Prefix{proxyNet, loopback},
			remoteAddr: "10.0.0.5:1234",
			xff:        []string{"127.0.0.1, 10.0.0.2"},
			wantIP:     "127.0.0.1",
		},
		{
			name:       "IPv4-mapped IPv6 peer matches IPv4 proxy prefix",
			proxies:    []netip.Prefix{proxyNet},
			remoteAddr: "[::ffff:10.0.0.5]:1234",
			xff:        []string{"203.0.113.9"},
			wantIP:     "203.0.113.9",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			instance := newTestApp(t, test.proxies...)
			request := httptest.NewRequest(http.MethodGet, "http://example.test/unknown", nil)
			request.RemoteAddr = test.remoteAddr
			if len(test.xff) > 0 {
				request.Header["X-Forwarded-For"] = test.xff
			}
			instance.publicHandler().ServeHTTP(httptest.NewRecorder(), request)
			entries := instance.recentLogsSnapshot()
			if len(entries) != 1 || entries[0].IP != test.wantIP {
				t.Fatalf("recorded IP = %+v, want %q", entries, test.wantIP)
			}
		})
	}
}

// blockingResponseWriter pauses on Write to occupy an admin concurrency slot
type blockingResponseWriter struct {
	*httptest.ResponseRecorder
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

// Write signals entry once and waits for release before delegating
func (w *blockingResponseWriter) Write(payload []byte) (int, error) {
	w.once.Do(func() { w.entered <- struct{}{} })
	<-w.release
	return w.ResponseRecorder.Write(payload)
}

// Record 503 overload responses in admin HTTP metrics
func TestAdminOverloadRecordsHTTPMetrics(t *testing.T) {
	instance := newTestApp(t)
	handler := instance.adminHandler(adminCredentials{})
	entered := make(chan struct{}, maxConcurrentAdmin)
	release := make(chan struct{})
	var waitGroup sync.WaitGroup

	for range maxConcurrentAdmin {
		waitGroup.Go(func() {
			writer := &blockingResponseWriter{
				ResponseRecorder: httptest.NewRecorder(),
				entered:          entered,
				release:          release,
			}
			handler.ServeHTTP(writer, httptest.NewRequest(http.MethodGet, "http://example.test/health", nil))
		})
	}

	for range maxConcurrentAdmin {
		<-entered
	}

	overloadResp := httptest.NewRecorder()
	handler.ServeHTTP(overloadResp, httptest.NewRequest(http.MethodGet, "http://example.test/health", nil))
	if overloadResp.Code != http.StatusServiceUnavailable {
		close(release)
		waitGroup.Wait()
		t.Fatalf("overload status = %d, want %d", overloadResp.Code, http.StatusServiceUnavailable)
	}

	close(release)
	waitGroup.Wait()

	families, err := instance.metricsRegistry.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, family := range families {
		if family.GetName() != "ghoney_http_requests_total" {
			continue
		}
		for _, metric := range family.Metric {
			labels := map[string]string{}
			for _, label := range metric.Label {
				labels[label.GetName()] = label.GetValue()
			}
			if labels["route"] == "/health" && labels["method"] == "GET" && labels["status"] == "503" {
				if metric.GetCounter().GetValue() != 1 {
					t.Fatalf("503 counter = %v, want 1", metric.GetCounter().GetValue())
				}
				return
			}
		}
	}
	t.Fatal("missing 503 metric series for overloaded admin request")
}
