package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// Create an isolated app instance and drain its stdout worker on cleanup
func newTestApp(t *testing.T, proxies ...netip.Prefix) *app {
	t.Helper()
	instance, err := newApp(io.Discard, proxies)
	if err != nil {
		t.Fatalf("newApp() error = %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		instance.shutdown(ctx)
	})
	return instance
}

// Add an event to the dashboard buffer
func logTestEvent(instance *app, attackType string, value confidence) {
	instance.recordEvent(detectionLogLevel(value), LogEntry{AttackType: attackType, Confidence: value})
}

// Compress a test body with gzip
func gzipTestBody(t *testing.T, value string) []byte {
	t.Helper()
	var body bytes.Buffer
	writer := gzip.NewWriter(&body)
	if _, err := writer.Write([]byte(value)); err != nil {
		t.Fatalf("write gzip body: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close gzip body: %v", err)
	}
	return body.Bytes()
}

// Compress one request body with the zlib wrapper required by HTTP deflate
func deflateTestBody(t *testing.T, value string) []byte {
	t.Helper()
	var body bytes.Buffer
	writer := zlib.NewWriter(&body)
	if _, err := writer.Write([]byte(value)); err != nil {
		t.Fatalf("write deflate body: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close deflate body: %v", err)
	}
	return body.Bytes()
}

// unreadableRequestBody catches unexpected body reads
type unreadableRequestBody struct{ t *testing.T }

// Read must never be called on a rejected request
func (body unreadableRequestBody) Read([]byte) (int, error) {
	body.t.Error("rejected request body was read")
	return 0, io.ErrUnexpectedEOF
}

// Close has no resources to release in this fixture
func (unreadableRequestBody) Close() error { return nil }

// eventTestSink provides a test writer for the logger
type eventTestSink func([]byte) (int, error)

// Let tests block or fail log writes
func (sink eventTestSink) Write(data []byte) (int, error) { return sink(data) }

// Inspect the full allowed body beyond the stored snippet
func TestRequestInspectionScansTheFullAllowedBody(t *testing.T) {
	instance := newTestApp(t)
	body := strings.Repeat("a", maxBodySnippetSize+50) + ";whoami"
	request := httptest.NewRequest(http.MethodPost, "http://example.test/", strings.NewReader(body))
	request.RemoteAddr = "192.0.2.10:1234"
	recorder := httptest.NewRecorder()
	nextCalled := false
	handler := instance.requestInspectionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))

	handler.ServeHTTP(recorder, request)

	if !nextCalled || recorder.Code != http.StatusNoContent {
		t.Fatalf("request was not forwarded successfully: called=%v status=%d", nextCalled, recorder.Code)
	}
	entries := instance.recentLogsSnapshot()
	if len(entries) != 1 || entries[0].AttackType != "Command Injection" {
		t.Fatalf("full body was not classified: logs=%+v", entries)
	}
	if len(entries[0].BodySnippet) > maxBodySnippetSize {
		t.Fatalf("stored body snippet exceeds %d bytes", maxBodySnippetSize)
	}
}

// Store each distinct detection produced by the middleware
func TestRequestInspectionStoresEachDistinctDetection(t *testing.T) {
	instance := newTestApp(t)
	request := httptest.NewRequest(
		http.MethodGet,
		"http://example.test/?p=../../etc/passwd&id=1%20UNION%20SELECT%20password%20FROM%20users&cmd=whoami%26%26id&file=php://filter/resource=/etc/passwd",
		nil,
	)
	request.RemoteAddr = "192.0.2.20:1234"
	recorder := httptest.NewRecorder()
	handler := instance.requestInspectionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusNoContent)
	}
	instance.logMutex.Lock()
	defer instance.logMutex.Unlock()
	got := make([]string, 0, len(instance.recentLogs))
	for _, entry := range instance.recentLogs {
		got = append(got, entry.AttackType)
	}
	want := []string{"Path Traversal", "SQL Injection", "Command Injection", "LFI/RFI"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("stored detection types = %v, want %v", got, want)
	}
}

// Reject oversized fixed and streamed bodies
func TestRequestInspectionRejectsOversizedBodies(t *testing.T) {
	for _, streamed := range []bool{false, true} {
		name := "fixed length"
		if streamed {
			name = "streamed"
		}
		t.Run(name, func(t *testing.T) {
			instance := newTestApp(t)
			request := httptest.NewRequest(http.MethodPost, "http://example.test/", strings.NewReader(strings.Repeat("x", maxRequestBodySize+1)))
			if streamed {
				request.ContentLength = -1
			}
			recorder := httptest.NewRecorder()
			nextCalled := false
			handler := instance.requestInspectionMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			}))

			handler.ServeHTTP(recorder, request)

			if nextCalled {
				t.Fatal("oversized request reached the next handler")
			}
			if recorder.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("status = %d, want %d", recorder.Code, http.StatusRequestEntityTooLarge)
			}
		})
	}
}

// Keep request input out of Prometheus labels
func TestMetricLabelsStayBounded(t *testing.T) {
	for index := range 1000 {
		path := "/scanner/" + strings.Repeat("x", index%50) + string(rune('a'+index%26))
		if route := metricRoute(path); route != unknownMetricRoute {
			t.Fatalf("metricRoute(%q) = %q, want %q", path, route, unknownMetricRoute)
		}
	}
	if method := metricMethod("CUSTOM-" + strings.Repeat("X", 100)); method != unknownMetricMethod {
		t.Fatalf("metricMethod() = %q, want %q", method, unknownMetricMethod)
	}
	if route := metricRoute("/static/app.js"); route != "/static/*" {
		t.Fatalf("static route = %q, want /static/*", route)
	}
}

// Keep valid UTF8 within the byte limit
func TestTruncateUTF8(t *testing.T) {
	value := strings.Repeat("é", 20)
	truncated := truncateUTF8(value, 11)
	if len(truncated) > 11 {
		t.Fatalf("truncated value is %d bytes, want at most 11", len(truncated))
	}
	if !utf8.ValidString(truncated) {
		t.Fatal("truncated value is not valid UTF-8")
	}

	// Replacement runes still count toward the byte limit
	repaired := truncateUTF8(string([]byte{0xff, 'a', 0xfe, 'b'}), 4)
	if len(repaired) > 4 {
		t.Fatalf("repaired value is %d bytes, want at most 4", len(repaired))
	}
	if !utf8.ValidString(repaired) {
		t.Fatal("repaired value is not valid UTF-8")
	}
}

// Decode content codings while forwarding the original bytes
func TestRequestInspectionHandlesContentEncodings(t *testing.T) {
	payload := `q=<script>alert(1)</script>`
	tests := []struct {
		name      string
		encodings []string
		body      []byte
	}{
		{"gzip", []string{"gzip"}, gzipTestBody(t, payload)},
		{"x-gzip", []string{"x-gzip"}, gzipTestBody(t, payload)},
		{"deflate", []string{"deflate"}, deflateTestBody(t, payload)},
		{"gzip stack", []string{"gzip, gzip"}, gzipTestBody(t, string(gzipTestBody(t, payload)))},
		{"identity", []string{"identity, gzip"}, gzipTestBody(t, payload)},
		{"mixed stack", []string{"gzip, deflate"}, deflateTestBody(t, string(gzipTestBody(t, payload)))},
		{"repeated fields", []string{"deflate", "gzip"}, gzipTestBody(t, string(deflateTestBody(t, payload)))},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			instance := newTestApp(t)
			request := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(test.body))
			request.Header["Content-Encoding"] = test.encodings
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response := httptest.NewRecorder()
			instance.requestInspectionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				forwarded, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(forwarded, test.body) {
					t.Errorf("forwarded body changed: %v", err)
				}
				w.WriteHeader(http.StatusNoContent)
			})).ServeHTTP(response, request)
			if response.Code != http.StatusNoContent {
				t.Fatalf("status = %d", response.Code)
			}
			entries := instance.recentLogsSnapshot()
			if len(entries) != 1 || entries[0].AttackType != "XSS" || !strings.Contains(entries[0].BodySnippet, "<script>") {
				t.Fatalf("decoded body logs = %+v", entries)
			}
		})
	}
}

// Inspect nested gzip payloads and preserve the original body
func TestRequestInspectionHandlesNestedGzipBodies(t *testing.T) {
	instance := newTestApp(t)
	rawBody := []byte(`u=' OR 1=1 --`)
	for range 6 {
		rawBody = gzipTestBody(t, string(rawBody))
	}
	request := httptest.NewRequest(http.MethodPost, "http://example.test/", bytes.NewReader(rawBody))
	request.Header.Set("Content-Encoding", "gzip")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	var forwardedBody []byte
	handler := instance.requestInspectionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwardedBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))

	handler.ServeHTTP(response, request)

	if response.Code != http.StatusNoContent || !bytes.Equal(forwardedBody, rawBody) {
		t.Fatalf("nested gzip forwarding status=%d body_preserved=%t", response.Code, bytes.Equal(forwardedBody, rawBody))
	}
	entries := instance.recentLogsSnapshot()
	if len(entries) != 1 || entries[0].AttackType != "SQL Injection" {
		t.Fatalf("nested gzip detection logs = %+v", entries)
	}
}

// Ignore undeclared compressed bytes instead of classifying binary coincidences
func TestRequestInspectionIgnoresUndeclaredNestedGzip(t *testing.T) {
	instance := newTestApp(t)
	// Stored blocks keep the payload visible regardless of compressor changes
	rawBody := []byte(`q=;whoami`)
	for range 2 {
		var body bytes.Buffer
		writer, err := gzip.NewWriterLevel(&body, gzip.NoCompression)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(rawBody); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		rawBody = body.Bytes()
	}
	request := httptest.NewRequest(http.MethodPost, "http://example.test/", bytes.NewReader(rawBody))
	response := httptest.NewRecorder()
	instance.requestInspectionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(response, request)

	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNoContent)
	}
	if entries := instance.recentLogsSnapshot(); len(entries) != 0 {
		t.Fatalf("undeclared binary body produced logs: %+v", entries)
	}
}

// Keep oversized inner gzip data from changing request acceptance
func TestRequestInspectionBoundsNestedGzipHeuristics(t *testing.T) {
	instance := newTestApp(t)
	innerBody := gzipTestBody(t, strings.Repeat("x", maxRequestBodySize+1))
	rawBody := gzipTestBody(t, string(innerBody))
	request := httptest.NewRequest(http.MethodPost, "http://example.test/", bytes.NewReader(rawBody))
	request.Header.Set("Content-Encoding", "gzip")
	response := httptest.NewRecorder()
	nextCalled := false
	handler := instance.requestInspectionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))

	handler.ServeHTTP(response, request)

	if !nextCalled || response.Code != http.StatusNoContent {
		t.Fatalf("nested gzip heuristic called=%t status=%d", nextCalled, response.Code)
	}
}

// Forward benign gzip content without creating detection events
func TestRequestInspectionForwardsBenignGzipBody(t *testing.T) {
	instance := newTestApp(t)
	rawBody := gzipTestBody(t, `{"message":"release notes","enabled":true}`)
	request := httptest.NewRequest(http.MethodPost, "http://example.test/", bytes.NewReader(rawBody))
	request.Header.Set("Content-Encoding", " GZip ")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	nextCalled := false
	instance.requestInspectionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(response, request)

	if !nextCalled || response.Code != http.StatusNoContent {
		t.Fatalf("benign gzip request called=%t status=%d", nextCalled, response.Code)
	}
	if entries := instance.recentLogsSnapshot(); len(entries) != 0 {
		t.Fatalf("benign gzip request produced logs: %+v", entries)
	}
}

// Reject malformed and oversized decoded gzip bodies before routing
func TestRequestInspectionRejectsInvalidGzipBodies(t *testing.T) {
	tests := []struct {
		name   string
		body   []byte
		status int
	}{
		{name: "malformed", body: []byte("not gzip"), status: http.StatusBadRequest},
		{name: "decoded too large", body: gzipTestBody(t, strings.Repeat("x", maxRequestBodySize+1)), status: http.StatusRequestEntityTooLarge},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			instance := newTestApp(t)
			request := httptest.NewRequest(http.MethodPost, "http://example.test/", bytes.NewReader(test.body))
			request.Header.Set("Content-Encoding", "gzip")
			response := httptest.NewRecorder()
			nextCalled := false
			instance.requestInspectionMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalled = true
			})).ServeHTTP(response, request)

			if nextCalled || response.Code != test.status {
				t.Fatalf("next called=%t status=%d, want false and %d", nextCalled, response.Code, test.status)
			}
		})
	}
}

// Keep medium confidence detections at info level
func TestDetectionLogLevelKeepsMediumAtInfo(t *testing.T) {
	if level := detectionLogLevel(confidenceHigh); level != "warn" {
		t.Fatalf("high-confidence level = %q, want warn", level)
	}
	if level := detectionLogLevel(confidenceMedium); level != "info" {
		t.Fatalf("medium-confidence level = %q, want info", level)
	}
}

// Keep oversized concurrent log records on distinct physical lines
func TestStructuredLoggerSerializesConcurrentEvents(t *testing.T) {
	var output bytes.Buffer
	logger := log.New(&output, "", 0)
	entry := LogEntry{
		UserAgent:   strings.Repeat(`\`, maxEventFieldSize),
		Path:        strings.Repeat(`\`, maxEventFieldSize),
		AttackType:  "XSS",
		Confidence:  confidenceHigh,
		Details:     strings.Repeat(`\`, maxEventFieldSize),
		RawQuery:    strings.Repeat(`\`, maxEventFieldSize),
		BodySnippet: strings.Repeat("\x00", maxBodySnippetSize),
	}

	const eventCount = 64
	var waitGroup sync.WaitGroup
	for range eventCount {
		waitGroup.Go(func() {
			writeStructuredEvent(logger, "warn", entry)
		})
	}
	waitGroup.Wait()

	lines := strings.Split(strings.TrimSuffix(output.String(), "\n"), "\n")
	if len(lines) != eventCount {
		t.Fatalf("physical log lines = %d, want %d", len(lines), eventCount)
	}
	for _, line := range lines {
		if len(line) <= 4096 {
			t.Fatalf("log line length = %d, want a record larger than PIPE_BUF", len(line))
		}
		if !strings.HasPrefix(line, "level=warn ") || strings.Count(line, "level=warn ") != 1 {
			t.Fatalf("corrupted structured log line")
		}
	}
}

// Keep detection metric cardinality bounded
func TestDetectionMetricLabelsStayBounded(t *testing.T) {
	instance := newTestApp(t)
	for index := range 100 {
		request := httptest.NewRequest(http.MethodGet, "http://example.test/probe-"+strings.Repeat("x", index)+"?id=1+OR+1=1", nil)
		response := httptest.NewRecorder()
		instance.requestInspectionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})).ServeHTTP(response, request)
	}

	families, err := instance.metricsRegistry.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, family := range families {
		if family.GetName() != "ghoney_honeypot_detections_total" {
			continue
		}
		// Nine attack families plus three body-rejection types across nine routes and two confidences bound the series count
		if len(family.Metric) > 12*9*2 {
			t.Fatalf("detection series = %d, exceeds fixed cardinality", len(family.Metric))
		}
		allowedRoutes := map[string]bool{
			"/admin": true, "/api/v1/auth": true, "/.git/config": true,
			"/dashboard": true, "/api/dashboard-data": true, "/metrics": true,
			"/health": true, "/static/*": true, unknownMetricRoute: true,
		}
		for _, metric := range family.Metric {
			for _, label := range metric.Label {
				switch label.GetName() {
				case "confidence":
					if label.GetValue() != string(confidenceHigh) && label.GetValue() != string(confidenceMedium) {
						t.Fatalf("unbounded confidence label = %q", label.GetValue())
					}
				case "route":
					if !allowedRoutes[label.GetValue()] {
						t.Fatalf("unbounded route label = %q", label.GetValue())
					}
				case "attack_type":
					if len(label.GetValue()) > maxEventFieldSize || strings.Contains(label.GetValue(), "probe-") {
						t.Fatalf("attacker input reached attack label = %q", label.GetValue())
					}
				default:
					t.Fatalf("unexpected detection metric label = %q", label.GetName())
				}
			}
		}
		return
	}
	t.Fatal("detection metric family was not registered")
}

// Reserve dashboard capacity when a new confidence class appears
func TestPartitionedEvictionAdmitsWeakSignals(t *testing.T) {
	instance := newTestApp(t)
	for range logBufferSize {
		logTestEvent(instance, "SQL Injection", confidenceHigh)
	}
	logTestEvent(instance, "NotFound", "")

	entries := instance.recentLogsSnapshot()
	if len(entries) != logBufferSize {
		t.Fatalf("buffer length = %d, want %d", len(entries), logBufferSize)
	}
	weakFound := false
	for _, entry := range entries {
		if entry.Confidence == "" {
			weakFound = true
			break
		}
	}
	if !weakFound {
		t.Fatal("weak signal was not admitted into its reserved dashboard capacity")
	}
}

// Preserve existing confidence classes during a high-volume alert flood
func TestPartitionedEvictionPreservesExistingClasses(t *testing.T) {
	instance := newTestApp(t)
	logTestEvent(instance, "HoneypotAccess", "")
	logTestEvent(instance, "SSRF", confidenceMedium)
	for range logBufferSize + 20 {
		logTestEvent(instance, "XSS", confidenceHigh)
	}

	entries := instance.recentLogsSnapshot()
	weakFound := false
	mediumFound := false
	highFound := false
	for _, entry := range entries {
		if entry.Confidence == "" {
			weakFound = true
		}
		if entry.Confidence == confidenceMedium {
			mediumFound = true
		}
		if entry.Confidence == confidenceHigh {
			highFound = true
		}
	}
	if !weakFound || !mediumFound || !highFound {
		t.Fatalf("reserved confidence classes missing: weak=%t medium=%t high=%t", weakFound, mediumFound, highFound)
	}
}

// Keep matched payloads beyond the logged prefix
func TestRequestInspectionRetainsMatchedEvidence(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		body       string
		attackType string
		token      string
		header     http.Header
	}{
		{name: "late query", path: "/?pad=" + strings.Repeat("a", 1500) + "&q=1%20union%20select", attackType: "SQL Injection", token: "union select"},
		{name: "late body", path: "/", body: strings.Repeat("a", 300) + ";whoami", attackType: "Command Injection", token: "whoami"},
		{name: "header", path: "/", header: http.Header{"X-Forwarded-For": {"admin' OR 1=1--"}}, attackType: "SQL Injection", token: "or 1=1"},
		{name: "late NoSQL key", path: "/", body: `{"comment":"$ne` + strings.Repeat("a", 1400) + `","filter":{"$where":"this.x"}}`, attackType: "NoSQL Injection", token: "$where"},
		{name: "late handler", path: "/", body: "<div " + strings.Repeat("a", 1200) + " onpointerdown=alert(1)>", attackType: "XSS", token: "onpointerdown="},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			instance := newTestApp(t)
			request := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(test.body))
			request.Header = test.header
			instance.publicHandler().ServeHTTP(httptest.NewRecorder(), request)
			for _, entry := range instance.recentLogsSnapshot() {
				if entry.AttackType == test.attackType {
					if entry.Method != http.MethodPost || !strings.Contains(entry.Sample, test.token) || len(entry.Sample) > maxBodySnippetSize {
						t.Fatalf("evidence = %+v", entry)
					}
					return
				}
			}
			t.Fatal("missing retained detection")
		})
	}
	instance := newTestApp(t)
	instance.publicHandler().ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/unknown", strings.NewReader("ordinary body")))
	entries := instance.recentLogsSnapshot()
	if len(entries) != 1 || entries[0].BodySnippet != "ordinary body" {
		t.Fatalf("unknown route logs = %+v", entries)
	}
}

// Log rejected requests without reading their bodies
func TestPublicOverloadIsLoggedWithoutInspection(t *testing.T) {
	instance := newTestApp(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	handler := concurrencyLimitMiddleware(1, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release
	}), http.HandlerFunc(instance.handlePublicOverload))
	go func() {
		defer close(finished)
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/hold", nil))
	}()
	defer func() {
		close(release)
		<-finished
	}()
	<-entered
	request := httptest.NewRequest(http.MethodPost, "/probe?q=1+OR+1=1", nil)
	request.Body = unreadableRequestBody{t: t}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Connection") != "close" {
		t.Fatalf("overload response = %+v", response.Result())
	}
	entries := instance.recentLogsSnapshot()
	if len(entries) != 1 || entries[0].AttackType != "Overload" || entries[0].Method != http.MethodPost || entries[0].Path != "/probe" {
		t.Fatalf("overload logs = %+v", entries)
	}
}

// Interrupt an incomplete body read when the request expires
func TestInspectionDeadlineInterruptsBodyRead(t *testing.T) {
	instance := newTestApp(t)
	called := make(chan struct{}, 1)
	handler := timeoutMiddleware(instance.requestInspectionMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called <- struct{}{} })))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 100*time.Millisecond)
		defer cancel()
		handler.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(server.Close)
	connection, err := net.DialTimeout("tcp", server.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(connection, "POST / HTTP/1.1\r\nHost: local\r\nContent-Length: 3\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("status = %d", response.StatusCode)
	}
	select {
	case <-called:
		t.Fatal("expired request reached the route")
	default:
	}
}

// Reject unsupported encodings before reading the body
func TestRequestInspectionRejectsUnsupportedEncodings(t *testing.T) {
	for _, encodings := range [][]string{{"br"}, {"gzip", "zstd"}, {"gzip,"}, {strings.Repeat("identity,", maxNestedGzipLayers) + "identity"}} {
		t.Run(strings.Join(encodings, "/"), func(t *testing.T) {
			instance := newTestApp(t)
			request := httptest.NewRequest(http.MethodPost, "/", nil)
			request.Header["Content-Encoding"] = encodings
			request.Body = unreadableRequestBody{t: t}
			response := httptest.NewRecorder()
			instance.requestInspectionMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unsupported coding reached the route") })).ServeHTTP(response, request)
			entries := instance.recentLogsSnapshot()
			if response.Code != http.StatusUnsupportedMediaType || len(entries) != 1 || entries[0].AttackType != "UnsupportedEncoding" || entries[0].Confidence != confidenceMedium {
				t.Fatalf("status=%d logs=%+v", response.Code, entries)
			}
		})
	}
}

// Check field detections, metrics and HTTP status when the body is rejected
func TestRejectedBodyRetainsFieldDetections(t *testing.T) {
	tests := []struct {
		name, target, body, encoding, header, attackType, rejection string
		rejectionConfidence                                         confidence
		status                                                      int
	}{
		{"unsupported query", "/?q=1+union+select", "ignored", "br", "", "SQL Injection", "UnsupportedEncoding", confidenceMedium, http.StatusUnsupportedMediaType},
		{"malformed header", "/", "invalid gzip", "gzip", "1 union select", "SQL Injection", "MalformedBody", confidenceHigh, http.StatusBadRequest},
		{"oversized path", "/../../etc/passwd", strings.Repeat("x", maxRequestBodySize+1), "", "", "Path Traversal", "LargeBody", confidenceHigh, http.StatusRequestEntityTooLarge},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			instance := newTestApp(t)
			request := httptest.NewRequest(http.MethodPost, test.target, strings.NewReader(test.body))
			if test.encoding != "" {
				request.Header.Set("Content-Encoding", test.encoding)
			}
			if test.header != "" {
				request.Header.Set("X-Probe", test.header)
			}
			response := httptest.NewRecorder()
			instance.requestInspectionMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("rejected body reached the next handler")
			})).ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
			counts := make(map[string]int)
			for _, entry := range instance.recentLogsSnapshot() {
				counts[entry.AttackType]++
				if entry.BodySnippet != "" {
					t.Fatal("rejected body retained as inspected text")
				}
			}
			if counts[test.attackType] != 1 || counts[test.rejection] != 1 {
				t.Fatalf("events = %v", counts)
			}

			families, err := instance.metricsRegistry.Gather()
			if err != nil {
				t.Fatalf("gather metrics: %v", err)
			}
			var fieldRecorded, rejectionRecorded bool
			for _, family := range families {
				if family.GetName() != "ghoney_honeypot_detections_total" {
					continue
				}
				for _, metric := range family.Metric {
					labels := make(map[string]string, len(metric.Label))
					for _, label := range metric.Label {
						labels[label.GetName()] = label.GetValue()
					}
					if metric.GetCounter().GetValue() != 1 {
						continue
					}
					switch labels["attack_type"] {
					case test.attackType:
						fieldRecorded = true
					case test.rejection:
						if labels["confidence"] == string(test.rejectionConfidence) {
							rejectionRecorded = true
						}
					}
				}
			}
			if !fieldRecorded || !rejectionRecorded {
				t.Fatalf("metrics field=%t rejection=%t", fieldRecorded, rejectionRecorded)
			}
		})
	}
}

// Check queue limits and shutdown when stdout is blocked
func TestEventWriterBackpressure(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	var output bytes.Buffer
	sink := eventTestSink(func(data []byte) (int, error) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
		return output.Write(data)
	})
	drops := make(chan string, 3)
	writer := newEventWriter(log.New(sink, "", 0), 1, func(reason string) { drops <- reason })
	writer.enqueue("info", LogEntry{Path: "/first"})
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("output worker did not start")
	}
	// Fail if enqueue waits for stdout
	enqueued := make(chan struct{})
	go func() {
		writer.enqueue("info", LogEntry{Path: "/second"})
		writer.enqueue("info", LogEntry{Path: "/dropped"})
		close(enqueued)
	}()
	select {
	case <-enqueued:
	case <-time.After(time.Second):
		t.Fatal("producer blocked on output")
	}
	select {
	case reason := <-drops:
		if reason != "queue_full" {
			t.Fatalf("drop reason = %q", reason)
		}
	default:
		t.Fatal("missing queue saturation accounting")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	writer.shutdown(ctx)
	writer.enqueue("info", LogEntry{})
	select {
	case reason := <-drops:
		if reason != "shutdown" {
			t.Fatalf("drop reason = %q", reason)
		}
	default:
		t.Fatal("missing shutdown accounting")
	}
	unblock()
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	writer.shutdown(ctx)
	select {
	case <-writer.done:
	default:
		t.Fatal("output worker did not drain")
	}
	if text := output.String(); strings.Count(text, "level=info") != 2 || strings.Index(text, "/first") >= strings.Index(text, "/second") {
		t.Fatalf("unexpected output: %q", text)
	}
}

// Count failed log writes
func TestEventWriterOutputFailure(t *testing.T) {
	drops := make(chan string, 1)
	sink := eventTestSink(func([]byte) (int, error) { return 0, errors.New("output unavailable") })
	writer := newEventWriter(log.New(sink, "", 0), 1, func(reason string) { drops <- reason })
	writer.enqueue("info", LogEntry{})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	writer.shutdown(ctx)
	select {
	case reason := <-drops:
		if reason != "write_error" {
			t.Fatalf("drop reason = %q", reason)
		}
	default:
		t.Fatal("missing output failure accounting")
	}
}

// Skip duplicate NotFound logging when inspection already flagged an attack on an unknown route
func TestAttackOnUnknownRouteDoesNotDuplicateNotFound(t *testing.T) {
	instance := newTestApp(t)
	request := httptest.NewRequest(http.MethodPost, "http://example.test/wp-login.php", strings.NewReader("u=' OR 1=1 --"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()

	instance.publicHandler().ServeHTTP(response, request)

	if response.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNotFound)
	}
	entries := instance.recentLogsSnapshot()
	if len(entries) != 1 || entries[0].AttackType != "SQL Injection" {
		t.Fatalf("logs = %+v, want only SQL Injection without NotFound", entries)
	}
}

// Log body read timeouts and client disconnects at info level without incrementing detection metrics
func TestBodyReadInterruptionLogsOperationalInfo(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		attackType string
		newRequest func() *http.Request
	}{
		{
			name:       "timeout",
			status:     http.StatusRequestTimeout,
			attackType: "InspectionTimeout",
			newRequest: func() *http.Request {
				return httptest.NewRequest(http.MethodPost, "http://example.test/", errorReadCloser{err: context.DeadlineExceeded})
			},
		},
		{
			name:       "client cancel",
			status:     http.StatusBadRequest,
			attackType: "MalformedBody",
			newRequest: func() *http.Request {
				ctx, cancel := context.WithCancel(context.Background())
				return httptest.NewRequest(http.MethodPost, "http://example.test/", cancellingReadCloser{cancel: cancel}).WithContext(ctx)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			instance, err := newApp(&output, nil)
			if err != nil {
				t.Fatalf("newApp() error = %v", err)
			}
			response := httptest.NewRecorder()
			instance.requestInspectionMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("interrupted body reached next handler")
			})).ServeHTTP(response, test.newRequest())

			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
			entries := instance.recentLogsSnapshot()
			if len(entries) != 1 || entries[0].AttackType != test.attackType || entries[0].Confidence != "" {
				t.Fatalf("logs = %+v", entries)
			}
			families, err := instance.metricsRegistry.Gather()
			if err != nil {
				t.Fatalf("gather metrics: %v", err)
			}
			for _, family := range families {
				if family.GetName() == "ghoney_honeypot_detections_total" && len(family.Metric) != 0 {
					t.Fatalf("unexpected detection metrics = %+v", family.Metric)
				}
			}
			flushCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			instance.shutdown(flushCtx)
			if !strings.Contains(output.String(), "level=info ") || strings.Contains(output.String(), "level=warn ") {
				t.Fatalf("unexpected log level in %q", output.String())
			}
		})
	}
}

// Reserve tail queue capacity for high-confidence alerts while shedding weaker events
func TestEventWriterReservesCapacityForHighConfidence(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)

	var output bytes.Buffer
	sink := eventTestSink(func(data []byte) (int, error) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
		return output.Write(data)
	})
	drops := make(chan string, 16)
	writer := newEventWriter(log.New(sink, "", 0), 8, func(reason string) { drops <- reason })
	writer.enqueue("info", LogEntry{Path: "/in-flight"})
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("output worker did not start")
	}

	for range 6 {
		writer.enqueue("info", LogEntry{Path: "/weak"})
	}
	writer.enqueue("info", LogEntry{Path: "/dropped-weak"})
	writer.enqueue("info", LogEntry{Path: "/dropped-medium", Confidence: confidenceMedium})
	if len(drops) != 2 {
		t.Fatalf("weak drop count = %d, want 2", len(drops))
	}

	writer.enqueue("warn", LogEntry{Path: "/reserved-high-1", Confidence: confidenceHigh})
	writer.enqueue("warn", LogEntry{Path: "/reserved-high-2", Confidence: confidenceHigh})
	if len(drops) != 2 {
		t.Fatalf("high-confidence events were dropped while reserved capacity remained: drops=%d", len(drops))
	}

	writer.enqueue("warn", LogEntry{Path: "/overflow-high", Confidence: confidenceHigh})
	if len(drops) != 3 {
		t.Fatalf("drop count after full queue = %d, want 3", len(drops))
	}

	unblock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	writer.shutdown(ctx)

	logged := output.String()
	if !strings.Contains(logged, "/reserved-high-1") || !strings.Contains(logged, "/reserved-high-2") {
		t.Fatalf("reserved high-confidence alerts missing from output: %q", logged)
	}
}

// errorReadCloser returns a fixed error on Read
type errorReadCloser struct{ err error }

// Read fails immediately with the configured error
func (reader errorReadCloser) Read([]byte) (int, error) { return 0, reader.err }

// Close succeeds without side effects
func (errorReadCloser) Close() error { return nil }

// cancellingReadCloser cancels a request context during Read
type cancellingReadCloser struct{ cancel context.CancelFunc }

// Read cancels the context and reports cancellation
func (reader cancellingReadCloser) Read([]byte) (int, error) {
	reader.cancel()
	return 0, context.Canceled
}

// Close succeeds without side effects
func (cancellingReadCloser) Close() error { return nil }
