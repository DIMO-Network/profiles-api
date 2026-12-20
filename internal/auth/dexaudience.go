// Package auth holds request authentication helpers.
package auth

import (
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/rs/zerolog"
)

// AudiencePolicy says which DIMO (dex) tokens this service accepts.
//
// dex signs the tokens of every Login with DIMO client with the same key, so a
// valid signature doesn't mean the token was issued to us. The audience must be
// one of our own clients. With Enforce false (the rollout default) unlisted
// tokens are only logged, so the allowlist can be confirmed from prod logs
// before anything is refused.
type AudiencePolicy struct {
	Audiences map[string]struct{}
	Issuer    string
	Enforce   bool
}

// NewAudiencePolicy builds a policy from a comma-separated audience list.
func NewAudiencePolicy(audiences, issuer string, enforce bool) AudiencePolicy {
	set := map[string]struct{}{}
	for _, a := range strings.Split(audiences, ",") {
		if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
			set[a] = struct{}{}
		}
	}
	return AudiencePolicy{Audiences: set, Issuer: strings.TrimSpace(issuer), Enforce: enforce}
}

// IssuerFromJWKSURL derives dex's issuer from its key set URL (<issuer>/keys).
func IssuerFromJWKSURL(jwksURL string) string {
	u := strings.TrimSpace(jwksURL)
	u = strings.TrimSuffix(strings.TrimSuffix(u, "/"), "/keys")
	return strings.TrimSuffix(u, "/")
}

// Check returns "" when the claims pass, else "issuer" or "audience".
func (p AudiencePolicy) Check(claims jwt.RegisteredClaims) string {
	if p.Issuer != "" && claims.Issuer != p.Issuer {
		return "issuer"
	}
	for _, a := range claims.Audience {
		if _, ok := p.Audiences[strings.ToLower(a)]; ok {
			return ""
		}
	}
	return "audience"
}

const logEvery = 10 * time.Minute

// Middleware checks the claims jwtware stored under "user". claimsOf extracts
// the registered claims from the service's claims type.
func (p AudiencePolicy) Middleware(logger *zerolog.Logger, claimsOf func(jwt.Claims) (jwt.RegisteredClaims, bool)) fiber.Handler {
	var mu sync.Mutex
	last := map[string]time.Time{}
	return func(c *fiber.Ctx) error {
		token, ok := c.Locals("user").(*jwt.Token)
		if !ok || token == nil {
			return fiber.NewError(fiber.StatusUnauthorized, "Missing or malformed JWT.")
		}
		claims, ok := claimsOf(token.Claims)
		if !ok {
			return fiber.NewError(fiber.StatusUnauthorized, "Missing or malformed JWT.")
		}
		reason := p.Check(claims)
		if reason == "" {
			return c.Next()
		}
		aud := strings.ToLower(strings.Join(claims.Audience, ","))
		key := reason + "|" + aud + "|" + claims.Issuer
		mu.Lock()
		shouldLog := time.Since(last[key]) >= logEvery
		if shouldLog {
			if len(last) > 1000 {
				clear(last)
			}
			last[key] = time.Now()
		}
		mu.Unlock()
		if shouldLog {
			// Client ids and the issuer are public; nothing secret is logged.
			logger.Warn().Str("reason", reason).Str("aud", aud).Str("iss", claims.Issuer).
				Str("path", c.Path()).Bool("enforced", p.Enforce).Msg("DEX_AUDIENCE_UNLISTED")
		}
		if p.Enforce {
			return fiber.NewError(fiber.StatusUnauthorized, "Token was not issued for this app.")
		}
		return c.Next()
	}
}
