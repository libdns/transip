package transip

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/libdns/transip/client"
)

// authServer is a fake api which passes the auth requests to the given handler
// and returns an empty zone for all other requests.
type authServer struct {
	*httptest.Server
	auth      int
	api       int
	signature string
}

func newAuthServer(t *testing.T, handler func(w http.ResponseWriter, attempt int, signature string)) *authServer {
	t.Helper()

	var server = new(authServer)

	server.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		w.Header().Set("content-type", "application/json")

		if r.URL.Path == "/v6/auth" {
			server.auth++
			server.signature = r.Header.Get("signature")
			handler(w, server.auth, server.signature)
			return
		}

		server.api++
		_, _ = io.WriteString(w, `{"dnsEntries": []}`)
	}))

	t.Cleanup(server.Close)

	return server
}

func newAuthProvider(t *testing.T, server *authServer) *Provider {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)

	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)

	if err != nil {
		t.Fatal(err)
	}

	base, err := url.Parse(server.URL + "/v6/")

	if err != nil {
		t.Fatal(err)
	}

	return &Provider{
		AuthLogin:    "test",
		PrivateKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		BaseUri:      (*ApiBaseUri)(base),
		TokenStorage: "memory",
	}
}

func TestProvider_AuthError(t *testing.T) {

	var tests = []struct {
		name     string
		status   int
		mime     string
		body     string
		expected string
		code     int
	}{
		{"json", 401, "application/json", `{"error": "Invalid signature"}`, "Invalid signature", 401},
		{"json without message", 403, "application/json", `{}`, "403 Forbidden", 403},
		{"json with empty body", 401, "application/json", ``, "401 Unauthorized", 401},
		{"empty body", 401, "", ``, "401 Unauthorized", 401},
		{"html", 502, "text/html", `<html>%s</html>`, "502 Bad Gateway", 502},
		{"success without token", 201, "application/json", `{}`, "no token in response", 0},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			var server = newAuthServer(t, func(w http.ResponseWriter, _ int, signature string) {
				w.Header().Set("content-type", test.mime)
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, strings.Replace(test.body, "%s", signature, 1))
			})

			var provider = newAuthProvider(t, server)

			_, err := provider.GetRecords(context.Background(), "example.com.")

			if err == nil {
				t.Fatal("expected an error")
			}

			if false == strings.Contains(err.Error(), test.expected) {
				t.Errorf("expected error to contain %q got %q", test.expected, err)
			}

			var response client.ErrorResponse

			if errors.As(err, &response); response.Code != test.code {
				t.Errorf("expected error code %d got %d", test.code, response.Code)
			}

			if strings.Contains(err.Error(), server.signature) || strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Errorf("error exposes credentials: %q", err)
			}

			if server.auth != 1 || server.api != 0 {
				t.Errorf("expected 1 auth and 0 api requests got %d and %d", server.auth, server.api)
			}
		})
	}
}

func TestProvider_AuthRateLimit(t *testing.T) {

	var rateLimit = func(w http.ResponseWriter) {
		w.Header().Set("x-rate-limit-reset", fmt.Sprint(time.Now().Add(time.Second).Unix()))
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error": "Too many requests"}`)
	}

	t.Run("recovers", func(t *testing.T) {

		var server = newAuthServer(t, func(w http.ResponseWriter, attempt int, _ string) {
			if attempt == 1 {
				rateLimit(w)
				return
			}

			var payload = fmt.Sprintf(`{"exp": %d}`, time.Now().Add(time.Hour).Unix())

			w.WriteHeader(http.StatusCreated)
			_, _ = fmt.Fprintf(w, `{"token": "e30.%s.x"}`, base64.RawURLEncoding.EncodeToString([]byte(payload)))
		})

		if _, err := newAuthProvider(t, server).GetRecords(context.Background(), "example.com."); err != nil {
			t.Fatal(err)
		}

		if server.auth != 2 || server.api != 1 {
			t.Errorf("expected 2 auth and 1 api requests got %d and %d", server.auth, server.api)
		}
	})

	t.Run("exhausted", func(t *testing.T) {

		var server = newAuthServer(t, func(w http.ResponseWriter, _ int, _ string) {
			rateLimit(w)
		})

		var provider = newAuthProvider(t, server)

		provider.MaxAttempts = 2

		_, err := provider.GetRecords(context.Background(), "example.com.")

		var response client.ErrorResponse

		if false == errors.As(err, &response) || response.Code != http.StatusTooManyRequests {
			t.Errorf("expected a rate limit error got %v", err)
		}

		if server.auth != 2 || server.api != 0 {
			t.Errorf("expected 2 auth and 0 api requests got %d and %d", server.auth, server.api)
		}
	})
}
