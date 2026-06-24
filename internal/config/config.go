package config

import (
	"log/slog"
	"os"
	"strconv"
	"time"
)

type Config struct {
	DatabaseURL  string
	HTTPAddr     string
	LogLevel     slog.Level
	ChallengeTTL time.Duration
}

func Load() Config {
	return Config{
		DatabaseURL:  getenv("DATABASE_URL", "postgres://devicecheck:devicecheck@localhost:5432/devicecheck?sslmode=disable"),
		HTTPAddr:     getenv("HTTP_ADDR", ":8080"),
		LogLevel:     parseLogLevel(getenv("LOG_LEVEL", "info")),
		ChallengeTTL: parseDurationSeconds(getenv("CHALLENGE_TTL_SECONDS", "120"), 120*time.Second),
	}
}

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func parseLogLevel(value string) slog.Level {
	switch value {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func parseDurationSeconds(value string, fallback time.Duration) time.Duration {
	seconds, err := strconv.Atoi(value)
	if err != nil || seconds <= 0 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}
