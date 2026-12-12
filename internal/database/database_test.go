package database

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/scanner"
)

func TestStoreSavesAndLoadsHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "searchserialsvks.db")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	defer store.Close()

	result := scanner.ScanResult{
		Target:     "https://example.com",
		Status:     "COMPLETED",
		StartedAt:  time.Now(),
		FinishedAt: time.Now(),
	}

	if err := store.Save(result); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	history, err := store.History()
	if err != nil {
		t.Fatalf("History() error = %v", err)
	}
	if len(history) != 1 {
		t.Fatalf("History() returned %d records, want 1", len(history))
	}
	if history[0].Target != result.Target {
		t.Fatalf("History() target = %q, want %q", history[0].Target, result.Target)
	}
}
