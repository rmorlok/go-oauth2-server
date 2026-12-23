package config

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOIDCOptions(t *testing.T) {
	cfg := &Config{}
	(OIDCOptions{}).ApplyTo(cfg)
	require.Nil(t, cfg.OIDC)
	encoded, err := json.Marshal(cfg)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), `"oidc"`)

	(OIDCOptions{Issuer: "https://example.com"}).ApplyTo(cfg)
	require.Equal(t, "https://example.com", cfg.OIDC.Issuer)
	(OIDCOptions{SigningKeyFile: "/private/keys/oidc.pem"}).ApplyTo(cfg)
	require.Equal(t, "https://example.com", cfg.OIDC.Issuer)
	require.Equal(t, "/private/keys/oidc.pem", cfg.OIDC.SigningKeyFile)
	encoded, err = json.Marshal(cfg)
	require.NoError(t, err)
	require.Contains(t, string(encoded), `"oidc":{"issuer":"https://example.com","signing_key_file":"/private/keys/oidc.pem"}`)
}

func TestTestModeCannotBeEnabledFromJSON(t *testing.T) {
	var cfg Config
	require.NoError(t, json.Unmarshal([]byte(`{"TestMode":true}`), &cfg))
	require.False(t, cfg.TestMode)
}
