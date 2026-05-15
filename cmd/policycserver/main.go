// Command policycserver is the policy-engine HTTP server. It wires the
// storage, evaluator, and API layers together per spec/14-project-layout.md.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	// Non-sqlite database drivers. The sqlite driver is registered by the
	// storage package itself.
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/scanoss/policy-engine/internal/api"
	"github.com/scanoss/policy-engine/internal/evaluator"
	"github.com/scanoss/policy-engine/internal/resolutions"
	"github.com/scanoss/policy-engine/internal/storage"
)

var requiredResolutions = []string{"osadl-matrix", "nist-insecure-algorithms"}

func main() {
	logger := setupLogger()

	cfg := loadConfig()

	db, err := storage.Open(cfg.dbDriver, cfg.dbDSN)
	if err != nil {
		logger.Error("open database", "err", err)
		os.Exit(1)
	}
	defer db.Close()

	if err := storage.RunMigrations(context.Background(), db, cfg.migrationsDir); err != nil {
		logger.Error("run migrations", "err", err)
		os.Exit(1)
	}

	auditLogger := storage.NewAuditLogger(db)
	policyRepo := storage.NewPolicyRepository(db, auditLogger)
	violationRepo := storage.NewViolationRepository(db, auditLogger)
	overrideRepo := storage.NewOverrideRepository(db, auditLogger)
	sysStateRepo := storage.NewSystemStateRepository(db)
	auditReader := storage.NewAuditReader(db)

	var resStore resolutions.ResolutionStore
	if cfg.resolutionsDir != "" {
		resStore = resolutions.NewFileStore(cfg.resolutionsDir, requiredResolutions)
	} else {
		resStore = resolutions.NewEmbeddedStore(requiredResolutions)
	}

	ev, err := evaluator.New(
		storage.NewEvaluatorPolicyRepo(policyRepo, sysStateRepo),
		resStore,
		storage.NewEvaluatorOverrideRepo(overrideRepo),
		evaluator.WithLogger(logger),
		evaluator.WithPollInterval(cfg.pollInterval),
		evaluator.WithExpireInterval(cfg.expireInterval),
		evaluator.WithAuditSink(storage.NewEvaluatorAuditSink(auditLogger)),
	)
	if err != nil {
		logger.Error("create evaluator", "err", err)
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// The initial reload is fatal: the system has no usable state without it.
	if err := ev.Reload(ctx); err != nil {
		logger.Error("initial reload", "err", err)
		os.Exit(1)
	}
	ev.Start(ctx)
	defer ev.Stop()

	router := api.NewRouter(api.Deps{
		Evaluator:        ev,
		Policies:         policyRepo,
		Violations:       violationRepo,
		Overrides:        overrideRepo,
		Audit:            auditReader,
		AuditLog:         auditLogger,
		DB:               db,
		Logger:           logger,
		Version:          version,
		BuildCommit:      buildCommit,
		AuditEvaluations: cfg.auditEvaluations,
	})

	srv := &http.Server{
		Addr:         cfg.serverAddr,
		Handler:      router,
		ReadTimeout:  cfg.readTimeout,
		WriteTimeout: cfg.writeTimeout,
	}

	go func() {
		logger.Info("server listening", "addr", cfg.serverAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("server failed", "err", err)
			cancel()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "err", err)
	}
}

// Build metadata; overridable via -ldflags "-X main.version=...".
var (
	version     = "0.1.0"
	buildCommit = "dev"
)

type config struct {
	dbDriver         string
	dbDSN            string
	migrationsDir    string
	serverAddr       string
	readTimeout      time.Duration
	writeTimeout     time.Duration
	resolutionsDir   string
	pollInterval     time.Duration
	expireInterval   time.Duration
	auditEvaluations bool
}

func loadConfig() config {
	return config{
		dbDriver:         envOr("DB_DRIVER", "sqlite"),
		dbDSN:            envOr("DB_DSN", "./policyc.db"),
		migrationsDir:    envOr("MIGRATIONS_DIR", "migrations"),
		serverAddr:       envOr("SERVER_ADDR", ":8080"),
		readTimeout:      envDuration("SERVER_READ_TIMEOUT", 30*time.Second),
		writeTimeout:     envDuration("SERVER_WRITE_TIMEOUT", 30*time.Second),
		resolutionsDir:   os.Getenv("RESOLUTIONS_DIR"),
		pollInterval:     envDuration("POLL_INTERVAL", 5*time.Second),
		expireInterval:   envDuration("EXPIRE_INTERVAL", 60*time.Second),
		auditEvaluations: os.Getenv("AUDIT_EVALUATIONS") == "true",
	}
}

func setupLogger() *slog.Logger {
	level := slog.LevelInfo
	switch os.Getenv("LOG_LEVEL") {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	var handler slog.Handler = slog.NewJSONHandler(os.Stdout, opts)
	if os.Getenv("LOG_FORMAT") == "text" {
		handler = slog.NewTextHandler(os.Stdout, opts)
	}
	logger := slog.New(handler)
	slog.SetDefault(logger)
	return logger
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	if d, err := time.ParseDuration(v); err == nil {
		return d
	}
	// Bare integers are interpreted as seconds.
	if n, err := strconv.Atoi(v); err == nil {
		return time.Duration(n) * time.Second
	}
	return fallback
}
