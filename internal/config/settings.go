package config

import (
	"github.com/DIMO-Network/shared/pkg/db"
)

// Settings contains the application config
type Settings struct {
	Environment             string      `yaml:"ENVIRONMENT"`
	Port                    string      `yaml:"PORT"`
	GRPCPort                string      `yaml:"GRPC_PORT"`
	LogLevel                string      `yaml:"LOG_LEVEL"`
	DB                      db.Settings `yaml:"DB"`
	ServiceName             string      `yaml:"SERVICE_NAME"`
	EmailHost               string      `yaml:"EMAIL_HOST"`
	EmailPort               string      `yaml:"EMAIL_PORT"`
	EmailUsername           string      `yaml:"EMAIL_USERNAME"`
	EmailPassword           string      `yaml:"EMAIL_PASSWORD"`
	EmailFrom               string      `yaml:"EMAIL_FROM"`
	JWTKeySetURL            string      `yaml:"JWT_KEY_SET_URL"`
	KafkaBrokers            string      `yaml:"KAFKA_BROKERS"`
	EventsTopic             string      `yaml:"EVENTS_TOPIC"`
	MonitoringPort          string      `yaml:"MON_PORT"`
	DevicesAPIGRPCAddr      string      `yaml:"DEVICES_API_GRPC_ADDR"`
	IdentityAPIURL          string      `yaml:"IDENTITY_API_URL"`
	EmailCodeDuration       string      `yaml:"EMAIL_CODE_DURATION"`
	CustomerIOAPIKey        string      `yaml:"CUSTOMER_IO_API_KEY"`
	DisableCustomerIOEvents bool        `yaml:"DISABLE_CUSTOMER_IO_EVENTS"`
	// DexAllowedAudiences is the comma-separated list of our Login with DIMO client ids.
	DexAllowedAudiences string `yaml:"DEX_ALLOWED_AUDIENCES"`
	// DexIssuer is the expected token issuer; empty derives it from JWT_KEY_SET_URL.
	DexIssuer string `yaml:"DEX_ISSUER"`
	// DexEnforceAudience refuses unlisted tokens; false only logs them.
	DexEnforceAudience bool `yaml:"DEX_ENFORCE_AUDIENCE"`
}

func (s *Settings) IsProduction() bool {
	return s.Environment == "prod" // this string is set in the helm chart values-prod.yaml
}
