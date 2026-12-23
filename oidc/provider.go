// Package oidc implements the opt-in OpenID Connect provider configuration,
// discovery metadata, and ID token signing keys.
package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/RichardKnop/go-oauth2-server/config"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const signingAlgorithm = jose.RS256

// Provider retains the validated issuer and signing key for the lifetime of
// the server. Discovery metadata and token signing use this same state,
// even if the underlying server config is reloaded.
type Provider struct {
	issuer string
	signer jose.Signer
	jwks   jose.JSONWebKeySet
}

// NewProvider initializes the configured OIDC provider. A nil OIDC config
// leaves the provider disabled. Test mode may generate a key when no file
// is supplied, which remains valid until the provider restarts.
func NewProvider(cfg *config.Config) (*Provider, error) {
	if cfg.OIDC == nil {
		return nil, nil
	}
	settings := *cfg.OIDC
	if err := validateIssuer(settings, cfg.TestMode || cfg.IsDevelopment); err != nil {
		return nil, err
	}

	key, err := loadSigningKey(settings.SigningKeyFile, cfg.TestMode)
	if err != nil {
		return nil, err
	}
	publicKey := jose.JSONWebKey{Key: &key.PublicKey, Algorithm: string(signingAlgorithm), Use: "sig"}
	thumbprint, err := publicKey.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, errors.New("oidc: could not derive signing key ID")
	}
	publicKey.KeyID = base64.RawURLEncoding.EncodeToString(thumbprint)
	options := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", publicKey.KeyID)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: signingAlgorithm, Key: key}, options)
	if err != nil {
		return nil, errors.New("oidc: could not initialize signer")
	}
	return &Provider{
		issuer: settings.Issuer,
		signer: signer,
		jwks:   jose.JSONWebKeySet{Keys: []jose.JSONWebKey{publicKey}},
	}, nil
}

func validateIssuer(settings config.OIDCConfig, development bool) error {
	issuer, err := url.Parse(settings.Issuer)
	if err != nil || (issuer.Scheme != "https" && issuer.Scheme != "http") ||
		issuer.Hostname() == "" || issuer.User != nil || issuer.Opaque != "" ||
		issuer.RawQuery != "" || issuer.ForceQuery || strings.Contains(settings.Issuer, "#") ||
		(issuer.Path != "" && issuer.Path != "/") || issuer.RawPath != "" ||
		!strings.HasPrefix(settings.Issuer, issuer.Scheme+"://") || strings.HasSuffix(issuer.Host, ":") {
		return errors.New("oidc: issuer must be an absolute HTTP(S) URL without credentials, subpath, query, or fragment")
	}
	if port := issuer.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return errors.New("oidc: issuer has an invalid port")
		}
	}
	// net/url permits some malformed IPv6 authorities. Brackets are
	// required for IPv6 literals and are not valid around other hosts.
	host := issuer.Hostname()
	if strings.HasPrefix(issuer.Host, "[") {
		address, err := netip.ParseAddr(host)
		if err != nil || !address.Is6() {
			return errors.New("oidc: issuer has an invalid IPv6 address")
		}
	} else if strings.Contains(host, ":") {
		return errors.New("oidc: issuer IPv6 address must be bracketed")
	}
	if issuer.Scheme == "http" && !(settings.AllowInsecureHTTP && development) {
		return errors.New("oidc: HTTPS issuer required unless insecure HTTP is explicitly enabled for development or test mode")
	}
	return nil
}

func loadSigningKey(path string, testMode bool) (*rsa.PrivateKey, error) {
	if path == "" {
		if !testMode {
			return nil, errors.New("oidc: signing key file is required outside test mode")
		}
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, errors.New("oidc: could not generate test signing key")
		}
		return key, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		// An operator may inadvertently paste key contents in the filename
		// setting. The OS error includes that setting, so omit its path.
		var pathError *os.PathError
		if errors.As(err, &pathError) {
			return nil, fmt.Errorf("oidc: could not read signing key file: %w", pathError.Err)
		}
		return nil, errors.New("oidc: could not read signing key file")
	}
	block, rest := pem.Decode(data)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 || len(block.Headers) != 0 {
		return nil, errors.New("oidc: signing key must be an unencrypted RSA private key PEM")
	}

	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed interface{}
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		key, _ = parsed.(*rsa.PrivateKey)
	}
	if err != nil || key == nil || key.N.BitLen() < 2048 || key.Validate() != nil {
		return nil, errors.New("oidc: signing key must be a valid RSA private key of at least 2048 bits")
	}
	return key, nil
}

// Issuer returns the exact configured issuer used in discovery and ID tokens.
func (p *Provider) Issuer() string { return p.issuer }

// SignIDToken signs the supplied claims with the configured issuer and key
// in the provider's JWKS. Errors deliberately omit claims and key material.
func (p *Provider) SignIDToken(claims interface{}) (string, error) {
	value, err := jwt.Signed(p.signer).
		Claims(claims).
		Claims(jwt.Claims{Issuer: p.issuer}).
		Serialize()
	if err != nil {
		return "", errors.New("oidc: could not sign ID token")
	}
	return value, nil
}
