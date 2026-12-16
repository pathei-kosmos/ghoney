package main

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// loggingResponseWriter tracks the first response status
type loggingResponseWriter struct {
	http.ResponseWriter
	statusCode  int
	wroteHeader bool
}

// Use the socket peer instead of forwarding headers
func remoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// Report whether an address falls inside any trusted proxy prefix
func ipInPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// Resolve the client IP from X-Forwarded-For only when the peer is a trusted proxy
func clientIP(r *http.Request, trustedProxies []netip.Prefix) string {
	peer := remoteIP(r.RemoteAddr)
	if len(trustedProxies) == 0 {
		return peer
	}
	peerAddr, err := netip.ParseAddr(peer)
	if err != nil {
		return peer
	}
	peerAddr = peerAddr.Unmap()
	if !ipInPrefixes(peerAddr, trustedProxies) {
		return peerAddr.String()
	}

	var hops []string
	for _, headerValue := range r.Header.Values("X-Forwarded-For") {
		for entry := range strings.SplitSeq(headerValue, ",") {
			hops = append(hops, strings.TrimSpace(entry))
		}
	}

	lastTrusted := peerAddr.String()
	for _, hop := range slices.Backward(hops) {
		addr, err := netip.ParseAddr(hop)
		if err != nil {
			return lastTrusted
		}
		addr = addr.Unmap()
		if !ipInPrefixes(addr, trustedProxies) {
			return addr.String()
		}
		lastTrusted = addr.String()
	}
	return lastTrusted
}

// Match the public lure routes
func isHoneypotPath(path string) bool {
	return path == "/admin" || path == "/api/v1/auth" || path == "/.git/config"
}

// Collapse paths into fixed Prometheus labels
func metricRoute(path string) string {
	switch path {
	case "/admin", "/api/v1/auth", "/.git/config", "/dashboard", "/api/dashboard-data", "/metrics", "/health":
		return path
	case "/static/admin.css", "/static/admin-login.js", "/static/style.css", "/static/app.js":
		return "/static/*"
	default:
		return unknownMetricRoute
	}
}

// Collapse custom methods into one Prometheus series
func metricMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return method
	default:
		return unknownMetricMethod
	}
}

// WriteHeader records the first status like net/http
func (w *loggingResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.statusCode = code
	w.ResponseWriter.WriteHeader(code)
}

// Write records the implicit success status before the body
func (w *loggingResponseWriter) Write(payload []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(payload)
}

// Unwrap exposes the wrapped writer to http.ResponseController
func (w *loggingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
