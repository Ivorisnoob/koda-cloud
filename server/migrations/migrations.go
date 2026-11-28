// Package migrations embeds the SQL migrations of both database dialects.
//
// Each dialect has its own directory with the same numbered files.
// 0000_bootstrap.sql creates the bookkeeping table and runs before every
// check; the numbered files after it run once each, in order, forward only.
package migrations

import "embed"

// SQLite holds the SQLite migrations under sqlite/.
//
//go:embed sqlite/*.sql
var SQLite embed.FS

// Postgres holds the PostgreSQL migrations under postgres/.
//
//go:embed postgres/*.sql
var Postgres embed.FS
