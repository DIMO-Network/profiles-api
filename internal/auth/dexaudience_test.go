package auth

import (
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

const (
	driver = "0xDriver0000000000000000000000000000000001"
	other  = "0xOther00000000000000000000000000000000003"
	iss    = "https://auth.dimo.zone"
)

func registered(c jwt.Claims) (jwt.RegisteredClaims, bool) {
	r, ok := c.(*jwt.RegisteredClaims)
	if !ok {
		return jwt.RegisteredClaims{}, false
	}
	return *r, true
}

func run(t *testing.T, p AudiencePolicy, claims *jwt.RegisteredClaims) (int, bool) {
	t.Helper()
	logger := zerolog.Nop()
	reached := false
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		if claims != nil {
			c.Locals("user", &jwt.Token{Claims: claims})
		}
		return c.Next()
	})
	app.Use(p.Middleware(&logger, registered))
	app.Get("/", func(c *fiber.Ctx) error { reached = true; return c.SendStatus(fiber.StatusOK) })
	resp, err := app.Test(httptest.NewRequest(fiber.MethodGet, "/", nil))
	require.NoError(t, err)
	return resp.StatusCode, reached
}

func TestPolicyParsesAndChecks(t *testing.T) {
	p := NewAudiencePolicy(" "+driver+" , ,", IssuerFromJWKSURL("https://auth.dimo.zone/keys"), false)
	require.Equal(t, iss, p.Issuer)
	require.Empty(t, p.Check(jwt.RegisteredClaims{Issuer: iss, Audience: jwt.ClaimStrings{other, driver}}))
	require.Equal(t, "audience", p.Check(jwt.RegisteredClaims{Issuer: iss, Audience: jwt.ClaimStrings{other}}))
	require.Equal(t, "audience", p.Check(jwt.RegisteredClaims{Issuer: iss}))
	require.Equal(t, "issuer", p.Check(jwt.RegisteredClaims{Issuer: "https://auth.dev.dimo.zone", Audience: jwt.ClaimStrings{driver}}))
	require.Empty(t, NewAudiencePolicy(driver, "", false).Check(jwt.RegisteredClaims{Issuer: "x", Audience: jwt.ClaimStrings{driver}}))
}

func TestMiddlewareLogModeLetsUnlistedThrough(t *testing.T) {
	p := NewAudiencePolicy(driver, iss, false)
	code, reached := run(t, p, &jwt.RegisteredClaims{Issuer: iss, Audience: jwt.ClaimStrings{other}})
	require.Equal(t, fiber.StatusOK, code)
	require.True(t, reached)
}

func TestMiddlewareEnforceRefusesUnlisted(t *testing.T) {
	p := NewAudiencePolicy(driver, iss, true)
	code, reached := run(t, p, &jwt.RegisteredClaims{Issuer: iss, Audience: jwt.ClaimStrings{other}})
	require.Equal(t, fiber.StatusUnauthorized, code)
	require.False(t, reached)

	code, reached = run(t, p, &jwt.RegisteredClaims{Issuer: iss, Audience: jwt.ClaimStrings{driver}})
	require.Equal(t, fiber.StatusOK, code)
	require.True(t, reached)
}

func TestMiddlewareNeedsAToken(t *testing.T) {
	code, reached := run(t, NewAudiencePolicy(driver, iss, false), nil)
	require.Equal(t, fiber.StatusUnauthorized, code)
	require.False(t, reached)
}
