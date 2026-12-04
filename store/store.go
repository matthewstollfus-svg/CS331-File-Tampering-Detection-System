// store/store.go - saves detected file changes to a database
//
// Every time the monitor detects an ADDED, EDITED or DELETED file, the change is
// saved as a row in a SQLite database file. The saved rows survive restarts, so
// the history of changes is never lost.
package store

import (
	"database/sql"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

const DefaultPath = "monitor.db"

// Change is one detected change (same shape as the Change type in main.go).
type Change struct {
	Type string
	Path string
}

// Record is one saved change, read back from the database.
type Record struct {
	ID         int64
	DetectedAt time.Time
	Type       string
	Path       string
}

// Store wraps the database connection.
type Store struct {
	db *sql.DB
}

// Open opens the database file (creating it if needed) and makes sure the
// changes table exists.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("opening database: %w", err)
	}

	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS changes (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			detected_at TEXT NOT NULL,
			type        TEXT NOT NULL,
			path        TEXT NOT NULL
		)`)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("creating table: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error {
	return s.db.Close()
}

// Record saves a batch of changes, all stamped with the current time.
func (s *Store) Record(changes []Change) error {
	if len(changes) == 0 {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() // does nothing if Commit succeeds

	now := time.Now().UTC().Format(time.RFC3339)
	for _, c := range changes {
		_, err := tx.Exec(
			`INSERT INTO changes (detected_at, type, path) VALUES (?, ?, ?)`,
			now, c.Type, c.Path,
		)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// History returns every saved change, newest first.
func (s *Store) History() ([]Record, error) {
	rows, err := s.db.Query(
		`SELECT id, detected_at, type, path FROM changes ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []Record
	for rows.Next() {
		var r Record
		var detected string
		if err := rows.Scan(&r.ID, &detected, &r.Type, &r.Path); err != nil {
			return nil, err
		}
		r.DetectedAt, _ = time.Parse(time.RFC3339, detected)
		records = append(records, r)
	}
	return records, rows.Err()
}
