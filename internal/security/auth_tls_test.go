package security

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

func TestGenerateTokenAndBearerMiddleware(t *testing.T) {
	tok1, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken() error = %v", err)
	}
	tok2, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken() second call error = %v", err)
	}
	if len(tok1) != 64 {
		t.Fatalf("len(tok1) = %d, want 64", len(tok1))
	}
	if _, err := hex.DecodeString(tok1); err != nil {
		t.Fatalf("tok1 is not valid hex: %v", err)
	}
	if tok1 == tok2 {
		t.Fatalf("two generated tokens must not be identical")
	}

	nextCalled := false
	handler := BearerAuthMiddleware(tok1, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	// Missing Authorization header
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth status = %d, want 401", rec.Code)
	}
	if nextCalled {
		t.Fatalf("next handler was called on missing auth")
	}
	var apiErr protocol.APIError
	if err := json.Unmarshal(rec.Body.Bytes(), &apiErr); err != nil {
		t.Fatalf("expected JSON APIError on 401: %v", err)
	}
	if apiErr.Code != "unauthorized" {
		t.Fatalf("APIError.Code = %q, want unauthorized", apiErr.Code)
	}

	// Wrong Bearer token
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+tok2)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rec.Code)
	}
	if nextCalled {
		t.Fatalf("next handler was called on wrong token")
	}

	// Wrong auth scheme
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set("Authorization", "Basic "+tok1)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong scheme status = %d, want 401", rec.Code)
	}

	// Empty server token fails closed
	emptyHandler := BearerAuthMiddleware("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set("Authorization", "Bearer ")
	emptyHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("empty server token status = %d, want 401", rec.Code)
	}

	// Exact match
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+tok1)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200", rec.Code)
	}
	if !nextCalled {
		t.Fatalf("next handler was not called on valid token")
	}
}

func TestWriteFile0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "secret.txt")
	if err := WriteFile0600(path, []byte("first")); err != nil {
		t.Fatalf("WriteFile0600 first write error = %v", err)
	}
	if err := WriteFile0600(path, []byte("second")); err != nil {
		t.Fatalf("WriteFile0600 overwrite error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile error = %v", err)
	}
	if string(data) != "second" {
		t.Fatalf("content = %q, want second", string(data))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat error = %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("perm = %o, want 0600", perm)
		}
	}
}

func TestSelfSignedCertAndPinnedClient(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "cert.pem")
	keyPath := filepath.Join(tmpDir, "key.pem")

	fp, err := EnsureSelfSignedCert(certPath, keyPath, []string{"mac-mini.local", "10.0.0.5"})
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert error = %v", err)
	}
	if fp == "" {
		t.Fatalf("fingerprint must not be empty")
	}

	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair error = %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate error = %v", err)
	}
	if gotFP := CertSHA256Fingerprint(leaf); gotFP != fp {
		t.Fatalf("CertSHA256Fingerprint = %q, want %q", gotFP, fp)
	}

	// Re-calling EnsureSelfSignedCert with existing cert returns the same fingerprint.
	fpAgain, err := EnsureSelfSignedCert(certPath, keyPath, []string{"mac-mini.local", "10.0.0.5"})
	if err != nil {
		t.Fatalf("second EnsureSelfSignedCert error = %v", err)
	}
	if fpAgain != fp {
		t.Fatalf("second EnsureSelfSignedCert fingerprint = %q, want %q", fpAgain, fp)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pong"))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pair},
	}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	// Exact fingerprint succeeds.
	pinnedClient := NewPinnedHTTPClient(fp, 5*time.Second)
	resp, err := pinnedClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("pinned client GET failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pinned client status = %d, want 200", resp.StatusCode)
	}

	// Normalized lowercase without colons also succeeds.
	rawHex := strings.ToLower(strings.ReplaceAll(fp, ":", ""))
	normClient := NewPinnedHTTPClient(rawHex, 5*time.Second)
	resp2, err := normClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("normalized fingerprint client GET failed: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("normalized fingerprint client status = %d, want 200", resp2.StatusCode)
	}

	// Mismatched fingerprint fails TLS handshake.
	wrongFP := strings.Repeat("00:", 31) + "00"
	if strings.EqualFold(strings.ReplaceAll(wrongFP, ":", ""), rawHex) {
		wrongFP = strings.Repeat("ff:", 31) + "ff"
	}
	wrongClient := NewPinnedHTTPClient(wrongFP, 5*time.Second)
	if resp3, err := wrongClient.Get(srv.URL); err == nil {
		_ = resp3.Body.Close()
		t.Fatalf("expected TLS pinning failure for mismatched fingerprint, got status %d", resp3.StatusCode)
	}

	// Malformed short fingerprint fails TLS handshake.
	badClient := NewPinnedHTTPClient("deadbeef", 5*time.Second)
	if resp4, err := badClient.Get(srv.URL); err == nil {
		_ = resp4.Body.Close()
		t.Fatalf("expected TLS pinning failure for malformed fingerprint, got status %d", resp4.StatusCode)
	}
}
