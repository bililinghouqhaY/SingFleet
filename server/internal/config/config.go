package config

import (
	"os"
	"strings"
)

const DefaultRPName = "SingFleet"

type Config struct {
	Listen, Database, RPID, RPName string
	RPOrigins                      []string
}

func env(fallback string, keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return fallback
}
func Load() Config {
	origins := strings.FieldsFunc(env("https://panel.example.com,http://localhost:3002", "SINGFLEET_RP_ORIGINS", "RP_ORIGINS", "RPOrigins"), func(r rune) bool { return r == ',' || r == ' ' })
	return Config{
		Listen:    env("127.0.0.1:3002", "SINGFLEET_LISTEN", "SINGFLEET_LISTEN_ADDR"),
		Database:  env("singfleet.db", "SINGFLEET_DB_PATH"),
		RPID:      env("panel.example.com", "SINGFLEET_RP_ID", "RP_ID", "RPID"),
		RPName:    env(DefaultRPName, "SINGFLEET_RP_NAME"),
		RPOrigins: origins,
	}
}
