// Package config is a helper package to encapsulate the work of getting
// configuration values and bundling them into a form that we can expose to the
// service.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
)

// Secret is a secret slice of bytes.
type Secret []byte

// LogValue implements [slog.LogValuer] and redacts the value in structured
// logs.
func (Secret) LogValue() slog.Value {
	return slog.StringValue("[redacted]")
}

// Config bundles all the parameters needed to execute the program.
type Config struct {
	// Address is the address to listen on, in the form domain:port.
	Address string
	// ClientID is the GitHub application client ID.
	ClientID string
	// PrivateKey is the GitHub application private key.
	PrivateKey Secret
	// WebhookSecret is the secret used to validate webhook payloads from GitHub.
	WebhookSecret Secret
	// StatusCheckLabel is the string used to identify the status check.
	StatusCheckLabel string
}

// FromEnv is a Config constructor that pulls configuration values from
// environment variables.
func FromEnv() (Config, error) {
	address, ok := os.LookupEnv("ADDRESS")
	if !ok {
		address = "localhost:8080"
	}

	clientID, ok := os.LookupEnv("CLIENT_ID")
	if !ok {
		return Config{}, errors.New("missing CLIENT_ID")
	}

	privateKey, ok := os.LookupEnv("PRIVATE_KEY")
	if !ok {
		return Config{}, errors.New("missing PRIVATE_KEY")
	}
	if err := os.Unsetenv("PRIVATE_KEY"); err != nil {
		return Config{}, fmt.Errorf("failed to unset PRIVATE_KEY: %w", err)
	}

	webhookSecret, ok := os.LookupEnv("WEBHOOK_SECRET")
	if !ok {
		return Config{}, errors.New("missing WEBHOOK_SECRET")
	}
	if err := os.Unsetenv("WEBHOOK_SECRET"); err != nil {
		return Config{}, fmt.Errorf("failed to unset WEBHOOK_SECRET: %w", err)
	}

	statusCheckLabel, ok := os.LookupEnv("STATUS_CHECK_LABEL")
	if !ok {
		statusCheckLabel = "Commit Signature"
	}

	return Config{
		Address:          address,
		ClientID:         clientID,
		PrivateKey:       Secret([]byte(privateKey)),
		WebhookSecret:    Secret([]byte(webhookSecret)),
		StatusCheckLabel: statusCheckLabel,
	}, nil
}
