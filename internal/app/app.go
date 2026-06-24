package app

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/config"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/database"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/httpapi"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/repository"
	"github.com/Harnamsingh27/zero-trust-device-check-api/internal/service"
)

func New(ctx context.Context, cfg config.Config, logger *slog.Logger) (*http.Server, func(), error) {
	pool, err := database.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, nil, err
	}

	if err := database.Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, nil, err
	}

	repo := repository.NewPostgres(pool)
	deviceService := service.New(repo, cfg.ChallengeTTL)
	handler := httpapi.NewHandler(deviceService, logger)

	server := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	return server, pool.Close, nil
}
