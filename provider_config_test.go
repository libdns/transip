package transip

import (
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

func TestProvider_GetPrivateKey(t *testing.T) {

	key, err := rsa.GenerateKey(rand.Reader, 2048)

	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(key)

	if err != nil {
		t.Fatal(err)
	}

	var pkcs8 = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	var pkcs1 = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	var file = filepath.Join(t.TempDir(), "key.pem")

	if err := os.WriteFile(file, []byte(pkcs8), 0600); err != nil {
		t.Fatal(err)
	}

	var tests = []struct {
		name  string
		value string
		valid bool
	}{
		{"pem", pkcs8, true},
		{"file", file, true},
		{"leading newline", "\n" + pkcs8, true},
		{"surrounding spaces", "  " + pkcs8 + "  ", true},
		{"pkcs1", pkcs1, false},
		{"escaped newlines", strings.ReplaceAll(pkcs8, "\n", `\n`), false},
		{"quoted", `"` + pkcs8 + `"`, false},
		{"without header", base64.StdEncoding.EncodeToString(der), false},
		{"short without header", base64.StdEncoding.EncodeToString(der)[:64], false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			result, err := (&Provider{PrivateKey: test.value}).GetPrivateKey()

			if test.valid {
				if err != nil {
					// not printing the error because it could contain the key
					t.Fatal("expected a valid key got an error")
				}

				if false == key.Equal(result) {
					t.Fatal("private key does not match")
				}

				return
			}

			if err == nil {
				t.Fatal("expected an error")
			}

			for _, line := range strings.Fields(strings.ReplaceAll(test.value, `\n`, "\n")) {
				if len(line) >= 16 && strings.Contains(err.Error(), line[:16]) {
					t.Fatal("error exposes the private key")
				}
			}
		})
	}

	t.Run("missing file", func(t *testing.T) {

		_, err := (&Provider{PrivateKey: filepath.Join(t.TempDir(), "missing.pem")}).GetPrivateKey()

		if false == errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected a not exist error got %v", err)
		}
	})
}
