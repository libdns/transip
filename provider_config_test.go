package transip

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestKey(t *testing.T) (key *rsa.PrivateKey, der []byte, encoded string) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)

	if err != nil {
		t.Fatal(err)
	}

	der, err = x509.MarshalPKCS8PrivateKey(key)

	if err != nil {
		t.Fatal(err)
	}

	return key, der, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func newTestFile(t *testing.T, content string) string {
	t.Helper()

	var file = filepath.Join(t.TempDir(), "key.pem")

	if err := os.WriteFile(file, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	return file
}

func TestProvider_GetPrivateKey(t *testing.T) {

	key, _, encoded := newTestKey(t)

	var tests = map[string]string{
		"pem":                        encoded,
		"pem with leading newline":   "\n" + encoded,
		"pem with spaces":            "  " + encoded + "  ",
		"pem with crlf":              strings.ReplaceAll(encoded, "\n", "\r\n"),
		"file":                       newTestFile(t, encoded),
		"file with trailing newline": newTestFile(t, encoded) + "\n",
	}

	for name, value := range tests {
		t.Run(name, func(t *testing.T) {

			var provider = &Provider{PrivateKey: value}

			result, err := provider.GetPrivateKey()

			if err != nil {
				// not printing the error because it could contain the key
				t.Fatal("expected a valid key got an error")
			}

			if false == key.Equal(result) {
				t.Error("private key does not match")
			}

			if provider.PrivateKey != value {
				t.Error("expected the private key property to be unchanged")
			}
		})
	}
}

// Malformed keys should fail without any part of the key in the error.
func TestProvider_GetPrivateKey_Malformed(t *testing.T) {

	key, der, encoded := newTestKey(t)

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	if err != nil {
		t.Fatal(err)
	}

	ecDer, err := x509.MarshalPKCS8PrivateKey(ec)

	if err != nil {
		t.Fatal(err)
	}

	var body = base64.StdEncoding.EncodeToString(der)
	var lines = strings.Split(strings.TrimSpace(encoded), "\n")
	var pkcs1 = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))

	var tests = map[string]string{
		"pkcs1":                    pkcs1,
		"not rsa":                  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDer})),
		"escaped newlines":         strings.ReplaceAll(encoded, "\n", `\n`),
		"quoted":                   `"` + encoded + `"`,
		"truncated":                encoded[:len(encoded)/2],
		"single line, no header":   body,
		"multiline, no header":     strings.Join(lines[1:len(lines)-1], "\n"),
		"multiline crlf, no begin": strings.Join(lines[1:], "\r\n"),
		"two short lines":          body[:20] + "\n" + body[20:40],
		"one line of key":          lines[5],
		"quoted, no header":        `"` + body + `"`,
	}

	var check = func(t *testing.T, value string, secret string) {
		t.Helper()

		_, err := (&Provider{PrivateKey: value}).GetPrivateKey()

		if err == nil {
			t.Fatal("expected an error")
		}

		for i := 0; i+16 <= len(secret); i++ {
			if strings.Contains(err.Error(), secret[i:i+16]) {
				t.Fatal("error exposes the private key")
			}
		}
	}

	for name, value := range tests {
		t.Run(name, func(t *testing.T) {
			check(t, value, value)
		})

		t.Run(name+" in file", func(t *testing.T) {
			check(t, newTestFile(t, value), value)
		})
	}
}

func TestProvider_GetPrivateKey_UnreadableFile(t *testing.T) {

	var long = "/" + strings.Repeat("directory/", 6) + "key"

	var tests = []struct {
		name  string
		value string
		shown bool
	}{
		{"absolute", "/missing/transip/private.key", true},
		{"relative", "./missing.pem", true},
		{"name only", "missing", true},
		{"windows", `C:\missing\transip.pem`, true},
		{"no extension", "/run/missing/transip", true},
		{"long with extension", long + ".pem", true},
		{"trailing newline", "/missing/transip/private.key\n", true},
		// can not be distinguished from a line of base64
		{"long without extension", long, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			_, err := (&Provider{PrivateKey: test.value}).GetPrivateKey()

			if false == errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected a not exist error got %v", err)
			}

			if shown := strings.Contains(err.Error(), strings.TrimSpace(test.value)); shown != test.shown {
				t.Errorf("expected path in error to be %t got %q", test.shown, err)
			}
		})
	}

	t.Run("directory", func(t *testing.T) {

		var dir = filepath.Join(t.TempDir(), "key.d")

		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}

		if _, err := (&Provider{PrivateKey: dir}).GetPrivateKey(); err == nil || false == strings.Contains(err.Error(), dir) {
			t.Errorf("expected an error with the path got %v", err)
		}
	})
}

func TestMaybePrivateKey(t *testing.T) {

	var tests = []struct {
		name     string
		value    string
		expected bool
	}{
		{"empty", "", false},
		{"39 base64 characters", strings.Repeat("a", 39), false},
		{"40 base64 characters", strings.Repeat("a", 40), true},
		{"all base64 characters", strings.Repeat("aZ09+/", 10) + "==", true},
		{"40 characters with dot", strings.Repeat("a", 39) + ".", false},
		{"255 characters", strings.Repeat("a.", 127) + "a", false},
		{"256 characters", strings.Repeat("a.", 128), true},
		{"newline", "a.\nb", true},
		{"carriage return", "a.\rb", true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if result := maybePrivateKey(test.value); result != test.expected {
				t.Errorf("expected %t got %t", test.expected, result)
			}
		})
	}
}
