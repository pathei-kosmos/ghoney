package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// trackingListener records whether startup cleanup closed it
type trackingListener struct {
	address net.Addr
	mu      sync.Mutex
	closed  bool
}

// Accept is not used in startup failure tests
func (listener *trackingListener) Accept() (net.Conn, error) {
	return nil, errors.New("accept is unavailable in test listener")
}

// Close records cleanup without touching a real socket
func (listener *trackingListener) Close() error {
	listener.mu.Lock()
	listener.closed = true
	listener.mu.Unlock()
	return nil
}

// Addr identifies the synthetic listener
func (listener *trackingListener) Addr() net.Addr {
	return listener.address
}

// Read the listener state without racing lifecycle code
func (listener *trackingListener) wasClosed() bool {
	listener.mu.Lock()
	defer listener.mu.Unlock()
	return listener.closed
}

// singleConnectionListener returns one in-memory connection for limit tests
type singleConnectionListener struct {
	connection net.Conn
	closed     bool
}

// Accept returns the configured connection once
func (listener *singleConnectionListener) Accept() (net.Conn, error) {
	if listener.connection == nil {
		return nil, net.ErrClosed
	}
	connection := listener.connection
	listener.connection = nil
	return connection, nil
}

// Close marks the synthetic listener closed
func (listener *singleConnectionListener) Close() error {
	listener.closed = true
	return nil
}

// Addr identifies the synthetic connection-limit listener
func (*singleConnectionListener) Addr() net.Addr { return staticAddr("limited") }

// staticAddr is a small net.Addr for lifecycle tests
type staticAddr string

// Network reports the test transport
func (address staticAddr) Network() string { return "test" }

// String distinguishes public and admin listeners
func (address staticAddr) String() string { return string(address) }

// Check credential rules for loopback and wildcard listeners
func TestLoadConfigEnforcesAdministrativeCredentials(t *testing.T) {
	tests := []struct {
		name      string
		address   string
		username  string
		password  string
		wantError bool
		wantAuth  bool
	}{
		{name: "native IPv4 loopback", address: "127.12.3.4:9090"},
		{name: "native IPv6 loopback", address: "[::1]:9090"},
		{name: "localhost is resolved", address: "localhost:9090", wantError: true},
		{name: "mapped address is not literal", address: "[::ffff:127.0.0.1]:9090", wantError: true},
		{name: "wildcard missing password", address: ":9090", wantError: true},
		{name: "wildcard authenticated", address: ":9090", password: "sixteen-byte-key!", wantAuth: true},
		{name: "loopback opt-in auth", address: "127.0.0.1:9090", password: "sixteen-byte-key!", wantAuth: true},
		{name: "short password", address: "127.0.0.1:9090", password: "too-short", wantError: true},
		{name: "oversized password", address: "127.0.0.1:9090", password: strings.Repeat("x", maxAdminPasswordBytes+1), wantError: true},
		{name: "colon in username", address: "127.0.0.1:9090", username: "bad:user", wantError: true},
		{name: "control in username", address: "127.0.0.1:9090", username: "bad\nuser", wantError: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(envAdminAddr, test.address)
			t.Setenv(envAdminUser, test.username)
			t.Setenv(envAdminPassword, test.password)
			t.Setenv(envAdminPasswordFile, "")
			configuration, err := loadConfig()
			if (err != nil) != test.wantError {
				t.Fatalf("loadConfig() error = %v, wantError=%v", err, test.wantError)
			}
			if err == nil && configuration.adminCredential.enabled != test.wantAuth {
				t.Fatalf("admin auth enabled = %v, want %v", configuration.adminCredential.enabled, test.wantAuth)
			}
		})
	}
}

// Read one trailing line ending without changing the password itself
func TestLoadConfigSupportsAdminPasswordFile(t *testing.T) {
	passwordPath := filepath.Join(t.TempDir(), "admin-password")
	if err := os.WriteFile(passwordPath, []byte("sixteen-byte-key!\r\n"), 0o600); err != nil {
		t.Fatalf("write password file: %v", err)
	}
	t.Setenv(envAdminAddr, ":9090")
	t.Setenv(envAdminPassword, "")
	t.Setenv(envAdminPasswordFile, passwordPath)

	configuration, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://example.test/dashboard", nil)
	request.SetBasicAuth(defaultAdminUser, "sixteen-byte-key!")
	response := httptest.NewRecorder()
	newTestApp(t).adminHandler(configuration.adminCredential).ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated status = %d, want %d", response.Code, http.StatusOK)
	}
}

// Reject ambiguous, unreadable and oversized password file settings
func TestLoadConfigRejectsInvalidAdminPasswordFiles(t *testing.T) {
	temporaryDirectory := t.TempDir()
	validPath := filepath.Join(temporaryDirectory, "valid-password")
	if err := os.WriteFile(validPath, []byte("sixteen-byte-key!"), 0o600); err != nil {
		t.Fatalf("write valid password file: %v", err)
	}
	oversizedPath := filepath.Join(temporaryDirectory, "oversized-password")
	if err := os.WriteFile(oversizedPath, []byte(strings.Repeat("x", maxAdminPasswordBytes+1)), 0o600); err != nil {
		t.Fatalf("write oversized password file: %v", err)
	}

	tests := []struct {
		name         string
		password     string
		passwordFile string
	}{
		{name: "both sources", password: "sixteen-byte-key!", passwordFile: validPath},
		{name: "missing file", passwordFile: filepath.Join(temporaryDirectory, "missing-password")},
		{name: "oversized file", passwordFile: oversizedPath},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(envAdminAddr, ":9090")
			t.Setenv(envAdminPassword, test.password)
			t.Setenv(envAdminPasswordFile, test.passwordFile)
			if _, err := loadConfig(); err == nil {
				t.Fatal("loadConfig() unexpectedly accepted invalid password file settings")
			}
		})
	}
}

// Parse trusted proxy IPs and CIDRs while rejecting invalid entries
func TestLoadConfigParsesTrustedProxies(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		want      []netip.Prefix
		wantError bool
	}{
		{name: "empty", raw: "   ", want: nil},
		{
			name: "single IPs and CIDRs normalized",
			raw:  " 127.0.0.1 , 192.168.1.5/24, ::1, ::ffff:10.0.0.1 ",
			want: []netip.Prefix{
				netip.MustParsePrefix("127.0.0.1/32"),
				netip.MustParsePrefix("192.168.1.0/24"),
				netip.MustParsePrefix("::1/128"),
				netip.MustParsePrefix("10.0.0.1/32"),
			},
		},
		{name: "empty entry rejected", raw: "10.0.0.1, ", wantError: true},
		{name: "invalid IP rejected", raw: "proxy.internal", wantError: true},
		{name: "invalid CIDR rejected", raw: "10.0.0.1/33", wantError: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(envAdminAddr, "127.0.0.1:9090")
			t.Setenv(envTrustedProxies, test.raw)
			configuration, err := loadConfig()
			if test.wantError {
				if err == nil || !strings.Contains(err.Error(), envTrustedProxies) {
					t.Fatalf("loadConfig() error = %v, want error naming %s", err, envTrustedProxies)
				}
				return
			}
			if err != nil {
				t.Fatalf("loadConfig() error = %v", err)
			}
			if len(configuration.trustedProxies) != len(test.want) {
				t.Fatalf("trustedProxies = %v, want %v", configuration.trustedProxies, test.want)
			}
			for index, prefix := range test.want {
				if configuration.trustedProxies[index] != prefix {
					t.Fatalf("trustedProxies[%d] = %v, want %v", index, configuration.trustedProxies[index], prefix)
				}
			}
		})
	}
}

// Release an accepted-connection slot exactly once on close
func TestLimitedListenerReleasesConnectionCapacity(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	base := &singleConnectionListener{connection: server}
	listener := newLimitedListener(base, 1).(*limitedListener)
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept limited connection: %v", err)
	}
	if len(listener.slots) != 1 {
		t.Fatalf("occupied slots = %d, want 1", len(listener.slots))
	}
	if err := accepted.Close(); err != nil {
		t.Fatalf("close limited connection: %v", err)
	}
	if len(listener.slots) != 0 {
		t.Fatalf("occupied slots after close = %d, want 0", len(listener.slots))
	}
	if err := listener.Close(); err != nil || !base.closed {
		t.Fatalf("close limited listener error=%v underlying_closed=%t", err, base.closed)
	}
}

// Close the first listener when the second bind fails
func TestRunClosesFirstListenerWhenSecondBindFails(t *testing.T) {
	publicListener := &trackingListener{address: staticAddr("public")}
	bindError := errors.New("admin bind failed")
	calls := 0
	dependencies := runtimeDependencies{
		listen: func(_, _ string) (net.Listener, error) {
			calls++
			if calls == 1 {
				return publicListener, nil
			}
			return nil, bindError
		},
		serve: func(*http.Server, net.Listener) error {
			t.Fatal("serve called after partial startup")
			return nil
		},
		banner: io.Discard,
		output: io.Discard,
	}

	err := runWithDependencies(context.Background(), appConfig{publicAddr: ":0", adminAddr: ":0"}, dependencies)
	if !errors.Is(err, bindError) {
		t.Fatalf("run error = %v, want bind error", err)
	}
	if !publicListener.wasClosed() {
		t.Fatal("public listener remained open after admin bind failure")
	}
}

// Collect both server errors during shutdown
func TestRunCollectsBothServerErrors(t *testing.T) {
	publicError := errors.New("public server failed")
	adminError := errors.New("admin server failed")
	listeners := []net.Listener{
		&trackingListener{address: staticAddr("public")},
		&trackingListener{address: staticAddr("admin")},
	}
	listenIndex := 0
	dependencies := runtimeDependencies{
		listen: func(_, _ string) (net.Listener, error) {
			listener := listeners[listenIndex]
			listenIndex++
			return listener, nil
		},
		serve: func(_ *http.Server, listener net.Listener) error {
			if listener.Addr().String() == "public" {
				return publicError
			}
			return adminError
		},
		banner: io.Discard,
		output: io.Discard,
	}

	err := runWithDependencies(context.Background(), appConfig{publicAddr: ":0", adminAddr: ":0"}, dependencies)
	if !errors.Is(err, publicError) || !errors.Is(err, adminError) {
		t.Fatalf("run error = %v, want both server errors", err)
	}
}

// Write the ASCII banner to stderr and keep stdout strictly single-line logfmt
func TestRunWritesBannerToStderrAndLogfmtToStdout(t *testing.T) {
	listeners := []net.Listener{
		&trackingListener{address: staticAddr("public")},
		&trackingListener{address: staticAddr("admin")},
	}
	listenIndex := 0
	var banner, output bytes.Buffer
	dependencies := runtimeDependencies{
		listen: func(_, _ string) (net.Listener, error) {
			listener := listeners[listenIndex]
			listenIndex++
			return listener, nil
		},
		serve: func(*http.Server, net.Listener) error {
			return http.ErrServerClosed
		},
		banner: &banner,
		output: &output,
	}

	if err := runWithDependencies(context.Background(), appConfig{publicAddr: ":8080", adminAddr: "127.0.0.1:9090"}, dependencies); err != nil {
		t.Fatalf("runWithDependencies() error = %v", err)
	}
	if banner.String() != asciiArtBanner {
		t.Fatalf("banner output = %q, want asciiArtBanner", banner.String())
	}
	stdoutLine := strings.TrimSuffix(output.String(), "\n")
	if strings.Contains(stdoutLine, "\n") || !strings.HasPrefix(stdoutLine, "level=info ") || !strings.Contains(stdoutLine, `msg="ghoney listening"`) {
		t.Fatalf("stdout output = %q, want single-line logfmt record", output.String())
	}
	if strings.Contains(output.String(), "|___/") {
		t.Fatalf("stdout unexpectedly contained ASCII banner: %q", output.String())
	}
}
