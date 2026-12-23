package config

// ServerOption overlays runserver CLI/env settings on the loaded config.
type ServerOption interface {
	ApplyTo(*Config)
}

// OIDCOptions supplies explicit CLI/env overrides for OIDC settings. Zero
// values leave existing config unchanged and keep OIDC disabled by default.
type OIDCOptions OIDCConfig

func (opts OIDCOptions) ApplyTo(cfg *Config) {
	if opts == (OIDCOptions{}) {
		return
	}
	var oidcConfig OIDCConfig
	if cfg.OIDC != nil {
		oidcConfig = *cfg.OIDC
	}
	if opts.Issuer != "" {
		oidcConfig.Issuer = opts.Issuer
	}
	if opts.SigningKeyFile != "" {
		oidcConfig.SigningKeyFile = opts.SigningKeyFile
	}
	if opts.AllowInsecureHTTP {
		oidcConfig.AllowInsecureHTTP = true
	}
	cfg.OIDC = &oidcConfig
}
