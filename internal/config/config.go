// Package config reads the service settings from environment variables.
package config

import "os"

type Config struct {
	Port          string // PORT, default 3000
	APIKey        string // API_KEY, Bearer token for all endpoints except health
	KeyThumbprint string // KEY_THUMBPRINT, SHA-1 hash of the signing certificate
	KeyPassword   string // KEY_PASSWORD, PIN of the key container
	Container     string // CONTAINER, key container for /api/sign-esia (optional)
}

func FromEnv() Config {
	return Config{
		Port:          getEnv("PORT", "3000"),
		APIKey:        os.Getenv("API_KEY"),
		KeyThumbprint: os.Getenv("KEY_THUMBPRINT"),
		KeyPassword:   os.Getenv("KEY_PASSWORD"),
		Container:     os.Getenv("CONTAINER"),
	}
}

func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}
