package main

import (
	"errors"
	"os"
)

// Filled at build time via -ldflags "-X main.embeddedBaseURL=... -X main.embeddedToken=...".
var (
	embeddedBaseURL string
	embeddedToken   string
)

type config struct {
	baseURL string
	token   string
}

// loadConfig mirrors clients/basic/src/config.ts: values are normally baked in
// at build time, with the environment as a fallback for local builds.
func loadConfig() (config, error) {
	baseURL := embeddedBaseURL
	if baseURL == "" {
		baseURL = os.Getenv("BASE_URL")
	}

	token := embeddedToken
	if token == "" {
		token = os.Getenv("TOKEN")
	}

	if baseURL == "" {
		return config{}, errors.New("BASE_URL is required")
	}
	if token == "" {
		return config{}, errors.New("TOKEN is required")
	}

	return config{baseURL: baseURL, token: token}, nil
}
