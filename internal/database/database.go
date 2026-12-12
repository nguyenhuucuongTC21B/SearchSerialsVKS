
package database

import (
	"database/sql"
	"encoding/json"
	"fmt"

	_ "github.com/mattn/go-sqlite3"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
)

type Store struct {
	DB *sql.DB
}

func NewStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, err
	}

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}

	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS scans (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			target TEXT NOT NULL,
			status TEXT NOT NULL,
			created_at TEXT NOT NULL,
			result_json TEXT NOT NULL
		)
	`)

	if err != nil {
		db.Close()
		return nil, err
	}

	return &Store{DB: db}, nil
}

func (s *Store) Save(result scanner.ScanResult) error {
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}

	_, err = s.DB.Exec(`
		INSERT INTO scans (
			target, status, created_at, result_json
		) VALUES (?, ?, ?, ?)
	`,
		result.Target,
		result.Status,
		result.StartedAt.Format("2006-01-02 15:04:05"),
		string(data),
	)

	return err
}

func (s *Store) History() ([]scanner.ScanResult, error) {
	rows, err := s.DB.Query(`
		SELECT result_json FROM scans
		ORDER BY id DESC LIMIT 500
	`)

	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []scanner.ScanResult

	for rows.Next() {
		var raw string

		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}

		var result scanner.ScanResult

		if err := json.Unmarshal(
			[]byte(raw), &result,
		); err != nil {
			return nil, fmt.Errorf("invalid history record: %w", err)
		}

		results = append(results, result)
	}

	return results, rows.Err()
}

func (s *Store) Close() error {
	return s.DB.Close()
}
