package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Read an environment override and ignore blank values
func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

// Read the admin secret from one source without loading unbounded files
func loadAdminPassword() (string, error) {
	password := os.Getenv(envAdminPassword)
	passwordFile := strings.TrimSpace(os.Getenv(envAdminPasswordFile))
	if password != "" && passwordFile != "" {
		return "", fmt.Errorf("%s and %s cannot be used together", envAdminPassword, envAdminPasswordFile)
	}
	if passwordFile == "" {
		return password, nil
	}

	file, err := os.Open(passwordFile)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", envAdminPasswordFile, err)
	}
	contents, readErr := io.ReadAll(io.LimitReader(file, int64(maxAdminPasswordBytes+3)))
	closeErr := file.Close()
	if readErr != nil {
		return "", fmt.Errorf("read %s: %w", envAdminPasswordFile, readErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close %s: %w", envAdminPasswordFile, closeErr)
	}

	password = string(contents)
	if before, ok := strings.CutSuffix(password, "\r\n"); ok {
		password = before
	} else if before, ok := strings.CutSuffix(password, "\n"); ok {
		password = before
	}
	return password, nil
}

// Parse comma-separated IPs and CIDRs for trusted reverse proxies
func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for part := range strings.SplitSeq(raw, ",") {
		item := strings.TrimSpace(part)
		if item == "" {
			return nil, fmt.Errorf("%s contains an empty entry", envTrustedProxies)
		}
		if strings.Contains(item, "/") {
			prefix, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("%s contains invalid CIDR %q: %w", envTrustedProxies, item, err)
			}
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("%s contains invalid address %q: %w", envTrustedProxies, item, err)
		}
		addr = addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}

// Validate security settings before opening sockets
func loadConfig() (appConfig, error) {
	configuration := appConfig{
		publicAddr: envOrDefault(envPublicAddr, defaultPublicAddr),
		adminAddr:  envOrDefault(envAdminAddr, defaultAdminAddr),
	}
	trustedProxies, err := parseTrustedProxies(os.Getenv(envTrustedProxies))
	if err != nil {
		return appConfig{}, err
	}
	configuration.trustedProxies = trustedProxies
	username := envOrDefault(envAdminUser, defaultAdminUser)
	for _, character := range username {
		if character == ':' || unicode.IsControl(character) {
			return appConfig{}, fmt.Errorf("%s contains a forbidden character", envAdminUser)
		}
	}
	password, err := loadAdminPassword()
	if err != nil {
		return appConfig{}, err
	}
	if password != "" && (len(password) < minAdminPasswordBytes || len(password) > maxAdminPasswordBytes) {
		return appConfig{}, fmt.Errorf("admin password must contain between %d and %d bytes", minAdminPasswordBytes, maxAdminPasswordBytes)
	}
	if !isLiteralLoopbackAddress(configuration.adminAddr) && password == "" {
		return appConfig{}, fmt.Errorf("%s or %s is required when %s is not literal loopback", envAdminPassword, envAdminPasswordFile, envAdminAddr)
	}
	if password != "" {
		configuration.adminCredential = adminCredentials{
			enabled:      true,
			usernameHash: sha256.Sum256([]byte(username)),
			passwordHash: sha256.Sum256([]byte(password)),
		}
	}
	return configuration, nil
}

// Accept only explicit loopback addresses without DNS resolution
func isLiteralLoopbackAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if strings.Contains(host, ":") {
		return ip.Equal(net.IPv6loopback)
	}
	ipv4 := ip.To4()
	return ipv4 != nil && ipv4[0] == 127
}

// Use explicit listeners so both binds finish before startup
func defaultRuntimeDependencies() runtimeDependencies {
	return runtimeDependencies{
		listen: net.Listen,
		serve: func(server *http.Server, listener net.Listener) error {
			return server.Serve(listener)
		},
		banner: os.Stderr,
		output: os.Stdout,
	}
}

// Open both sockets before reporting readiness
func run(ctx context.Context) error {
	configuration, err := loadConfig()
	if err != nil {
		return err
	}
	return runWithDependencies(ctx, configuration, defaultRuntimeDependencies())
}

// Clean up partial startup and collect both server errors
func runWithDependencies(ctx context.Context, configuration appConfig, dependencies runtimeDependencies) error {
	if dependencies.banner == nil {
		dependencies.banner = os.Stderr
	}
	if dependencies.output == nil {
		dependencies.output = os.Stdout
	}
	instance, err := newApp(dependencies.output, configuration.trustedProxies)
	if err != nil {
		return err
	}
	defer func() {
		flushContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		instance.shutdown(flushContext)
	}()

	publicListener, err := dependencies.listen("tcp", configuration.publicAddr)
	if err != nil {
		return fmt.Errorf("listen on public address %q: %w", configuration.publicAddr, err)
	}
	adminListener, err := dependencies.listen("tcp", configuration.adminAddr)
	if err != nil {
		closeErr := publicListener.Close()
		return errors.Join(fmt.Errorf("listen on admin address %q: %w", configuration.adminAddr, err), closeErr)
	}
	publicListener = newLimitedListener(publicListener, maxOpenPublicConnections)
	adminListener = newLimitedListener(adminListener, maxOpenAdminConnections)

	servers := []*http.Server{
		newHTTPServer(configuration.publicAddr, instance.publicHandler()),
		newHTTPServer(configuration.adminAddr, instance.adminHandler(configuration.adminCredential)),
	}
	listeners := []net.Listener{publicListener, adminListener}
	serverErrors := make(chan error, len(servers))
	for index := range servers {
		server := servers[index]
		listener := listeners[index]
		go func() {
			serverErrors <- dependencies.serve(server, listener)
		}()
	}

	_, _ = fmt.Fprint(dependencies.banner, asciiArtBanner)
	instance.stdoutEvents.logger.Printf("level=info ts=%s msg=%q public_addr=%q admin_addr=%q",
		time.Now().UTC().Format(time.RFC3339),
		"ghoney listening",
		configuration.publicAddr,
		configuration.adminAddr,
	)

	collected := make([]error, 0, len(servers)+len(servers))
	serveResults := 0
	select {
	case <-ctx.Done():
	case serveErr := <-serverErrors:
		serveResults++
		collected = append(collected, normalizeServerError(serveErr))
	}

	// Start both graceful shutdowns under one deadline
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	shutdownErrors := make(chan error, len(servers))
	for _, server := range servers {
		go func() {
			shutdownErrors <- server.Shutdown(shutdownCtx)
		}()
	}
	for range servers {
		collected = append(collected, <-shutdownErrors)
	}
	// Close both listeners in case cancellation wins before Serve starts
	for _, listener := range listeners {
		if closeErr := listener.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			collected = append(collected, closeErr)
		}
	}
	for serveResults < len(servers) {
		collected = append(collected, normalizeServerError(<-serverErrors))
		serveResults++
	}
	return errors.Join(collected...)
}

// limitedListener bounds accepted sockets, including idle keep-alive clients
type limitedListener struct {
	net.Listener
	slots     chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// newLimitedListener wraps one listener with a fixed connection budget
func newLimitedListener(listener net.Listener, limit int) net.Listener {
	return &limitedListener{
		Listener: listener,
		slots:    make(chan struct{}, limit),
		done:     make(chan struct{}),
	}
}

// Accept waits for capacity without preventing listener shutdown
func (listener *limitedListener) Accept() (net.Conn, error) {
	select {
	case listener.slots <- struct{}{}:
	case <-listener.done:
		return nil, net.ErrClosed
	}
	connection, err := listener.Listener.Accept()
	if err != nil {
		<-listener.slots
		return nil, err
	}
	return &limitedConnection{Conn: connection, release: func() { <-listener.slots }}, nil
}

// Close unblocks pending accepts before closing the underlying socket
func (listener *limitedListener) Close() error {
	listener.closeOnce.Do(func() { close(listener.done) })
	return listener.Listener.Close()
}

// limitedConnection returns its listener slot exactly once
type limitedConnection struct {
	net.Conn
	release   func()
	closeOnce sync.Once
}

// Close releases capacity even when the underlying close reports an error
func (connection *limitedConnection) Close() error {
	err := connection.Conn.Close()
	connection.closeOnce.Do(connection.release)
	return err
}

// Ignore only the normal result of graceful shutdown
func normalizeServerError(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	if err == nil {
		return errors.New("HTTP server stopped unexpectedly")
	}
	return err
}
