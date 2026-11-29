package db

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

//go:embed migrations/*.sql
var migrations embed.FS

var schemaName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Schema is the Postgres schema authkit owns.
const Schema = "authkit"

// Provider returns a goose provider for the embedded migrations.
func Provider(ctx context.Context, pool *pgxpool.Pool) (*goose.Provider, func() error, error) {
	sub, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return nil, nil, err
	}
	return SchemaProvider(ctx, pool, Schema, sub)
}

// SchemaProvider returns a goose provider for fsys that keeps its version table in schema, creating the schema.
func SchemaProvider(ctx context.Context, pool *pgxpool.Pool, schema string, fsys fs.FS) (*goose.Provider, func() error, error) {
	if !schemaName.MatchString(schema) {
		return nil, nil, fmt.Errorf("schema %q must be a lower-case identifier", schema)
	}
	ident := pgx.Identifier{schema}.Sanitize()
	if _, err := pool.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+ident); err != nil {
		return nil, nil, fmt.Errorf("create schema: %w", err)
	}
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return nil, nil, err
	}
	sqlDB := stdlib.OpenDBFromPool(pool)
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, fsys,
		goose.WithTableName(schema+".goose_db_version"),
		goose.WithSessionLocker(locker),
		goose.WithDisableGlobalRegistry(true),
	)
	if err != nil {
		_ = sqlDB.Close()
		return nil, nil, err
	}
	return p, sqlDB.Close, nil
}

// Migrate applies all pending migrations.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	p, closeDB, err := Provider(ctx, pool)
	if err != nil {
		return err
	}
	return up(ctx, p, closeDB)
}

// MigrateSchema applies fsys's pending migrations with the version table in schema.
func MigrateSchema(ctx context.Context, pool *pgxpool.Pool, schema string, fsys fs.FS) error {
	p, closeDB, err := SchemaProvider(ctx, pool, schema, fsys)
	if err != nil {
		return err
	}
	return up(ctx, p, closeDB)
}

func up(ctx context.Context, p *goose.Provider, closeDB func() error) error {
	defer func() { _ = closeDB() }()
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("migrate up: %w", err)
	}
	return nil
}

// MigrateDown rolls back every migration.
func MigrateDown(ctx context.Context, pool *pgxpool.Pool) error {
	p, closeDB, err := Provider(ctx, pool)
	if err != nil {
		return err
	}
	defer func() { _ = closeDB() }()
	if _, err := p.DownTo(ctx, 0); err != nil {
		return fmt.Errorf("migrate down: %w", err)
	}
	return nil
}
