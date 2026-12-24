package configuration_test

import (
	"os"
	"testing"

	"github.com/fionn/commit-signature-verifier/internal/configuration"
)

// Test redacting secrets in slog output.
func TestSecretRedaction(t *testing.T) {
	secret := configuration.Secret([]byte("yolo"))
	secretRepresentation := secret.LogValue()
	if secretRepresentation.String() != "[redacted]" {
		t.Fatalf("Failed to redact secret")
	}
}

// Test setting configuration from environment.
func TestFromEnv(t *testing.T) {
	baseEnv := map[string]string{
		"ADDRESS":            "localhost:1234",
		"CLIENT_ID":          "aaa456",
		"PRIVATE_KEY":        "private key",
		"WEBHOOK_SECRET":     "webhook secret",
		"STATUS_CHECK_LABEL": "Commit Signature (test version)",
	}

	for key := range baseEnv {
		if err := os.Unsetenv(key); err != nil {
			t.Fatalf("Couldn't unset environment variable %s prior to test: %s", key, err)
		}
	}

	t.Run("FullEnv", func(t *testing.T) {
		for key, value := range baseEnv {
			t.Setenv(key, value)
		}

		_, err := configuration.FromEnv()
		if err != nil {
			t.Fatalf("Failed to set configuration from environment: %s", err)
		}
	})
}
