package store

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

type migration struct {
	version int64
	name    string
	sql     string
}

// loadMigrations reads NNNN_name.sql files from fsys/dir. 0000 is the
// bootstrap; the rest must be numbered 1, 2, 3 ... with no gaps.
func loadMigrations(fsys fs.FS, dir string) (bootstrap string, list []migration, err error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return "", nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".sql") {
			continue
		}
		num, _, ok := strings.Cut(name, "_")
		if !ok || len(num) != 4 {
			return "", nil, fmt.Errorf("migration %s: name must be NNNN_name.sql", name)
		}
		v, err := strconv.ParseInt(num, 10, 64)
		if err != nil {
			return "", nil, fmt.Errorf("migration %s: %w", name, err)
		}
		body, err := fs.ReadFile(fsys, path.Join(dir, name))
		if err != nil {
			return "", nil, err
		}
		if v == 0 {
			bootstrap = string(body)
			continue
		}
		list = append(list, migration{version: v, name: name, sql: string(body)})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].version < list[j].version })
	for i, m := range list {
		if m.version != int64(i+1) {
			return "", nil, fmt.Errorf("migrations: expected %04d, found %s", i+1, m.name)
		}
	}
	if bootstrap == "" {
		return "", nil, fmt.Errorf("migrations: 0000 bootstrap missing")
	}
	return bootstrap, list, nil
}

// Option changes how a database is opened.
type Option func(*options)

type options struct{ keepSchema bool }

// KeepSchema opens a database without upgrading it, and refuses one older
// than this program with ErrTooOld. It is for commands run beside a server:
// upgrading the database under a server that does not know the new schema
// would stop that server from starting again. An empty database is still set
// up, since no server uses it yet.
func KeepSchema(o *options) { o.keepSchema = true }

// migrate brings the database to the newest schema, in one transaction, and
// refuses a database newer than this server knows.
func migrate(ctx context.Context, b backend, fsys fs.FS, dir string, opts []Option) (int64, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	bootstrap, list, err := loadMigrations(fsys, dir)
	if err != nil {
		return 0, err
	}
	latest := int64(len(list))
	var version int64
	err = b.writeTx(ctx, func(q queries) error {
		if err := q.migrationLock(ctx); err != nil {
			return err
		}
		if err := q.execMigration(ctx, bootstrap); err != nil {
			return fmt.Errorf("bootstrap: %w", err)
		}
		current, err := q.schemaVersion(ctx)
		if err != nil {
			return err
		}
		if current > latest {
			return fmt.Errorf("%w: schema %d, this server knows up to %d", ErrTooNew, current, latest)
		}
		if o.keepSchema && current > 0 && current < latest {
			return fmt.Errorf("%w: schema %d, this program needs %d", ErrTooOld, current, latest)
		}
		for _, m := range list[current:] {
			if err := q.execMigration(ctx, m.sql); err != nil {
				return fmt.Errorf("migration %s: %w", m.name, err)
			}
			if err := q.recordMigration(ctx, m.version, time.Now().UnixMilli()); err != nil {
				return err
			}
		}
		version = latest
		return nil
	})
	return version, err
}
