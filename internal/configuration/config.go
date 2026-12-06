// Package configuration is a helper package to encapsulate the work of getting
// configuration values and bundling them into a form that we can expose to the
// service.
package configuration

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
)

// Secret is a secret slice of bytes.
type Secret []byte

// LogValue implements [slog.LogValuer] and redacts the value in structured
// logs.
func (Secret) LogValue() slog.Value {
	return slog.StringValue("[redacted]")
}

// Configuration bundles all the parameters needed to execute the program.
type Configuration struct {
	// Address is the address to listen on, in the form domain:port.
	Address string
	// InstallationID is the GitHub application installation ID.
	InstallationID int64
	// AppID is the GitHub application ID.
	AppID int64
	// PrivateKey is the GitHub application private key.
	PrivateKey Secret
	// WebhookSecret is the secret used to validate webhook payloads from Github.
	WebhookSecret Secret
}

// FromEnv is a Configuration constructor that pulls configuration values from
// environment variables.
func FromEnv() (*Configuration, error) {
	address, ok := os.LookupEnv("ADDRESS")
	if !ok {
		address = "localhost:8080"
	}

	installationIDStr, ok := os.LookupEnv("INSTALLATION_ID")
	if !ok {
		return nil, errors.New("missing INSTALLATION_ID")
	}
	installationID, err := strconv.ParseInt(installationIDStr, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("bad INSTALLATION_ID %s: %w", installationIDStr, err)
	}

	appIDStr, ok := os.LookupEnv("APP_ID")
	if !ok {
		return nil, errors.New("missing APP_ID")
	}
	appID, err := strconv.ParseInt(appIDStr, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("bad APP ID %s: %w", appIDStr, err)
	}

	privateKey, ok := os.LookupEnv("PRIVATE_KEY")
	if !ok {
		return nil, errors.New("missing PRIVATE_KEY")
	}
	if err := os.Unsetenv("PRIVATE_KEY"); err != nil {
		return nil, fmt.Errorf("failed to unset PRIVATE_KEY: %w", err)
	}

	webhookSecret, ok := os.LookupEnv("WEBHOOK_SECRET")
	if !ok {
		return nil, errors.New("missing WEBHOOK_SECRET")
	}
	if err := os.Unsetenv("WEBHOOK_SECRET"); err != nil {
		return nil, fmt.Errorf("failed to unset WEBHOOK_SECRET: %w", err)
	}

	return &Configuration{
		Address:        address,
		InstallationID: installationID,
		AppID:          appID,
		PrivateKey:     Secret([]byte(privateKey)),
		WebhookSecret:  Secret([]byte(webhookSecret)),
	}, nil
}
