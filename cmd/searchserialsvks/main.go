package main

import (
	"log"
	"os"
	"path/filepath"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/app"
)

func main() {
	logFile, err := os.OpenFile(
		filepath.Join(os.TempDir(), "SearchSerialsVKS-startup.log"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY,
		0600,
	)
	if err == nil {
		log.SetOutput(logFile)
		defer logFile.Close()
	}
	log.Print("Process started")

	desktop, err := app.New()
	log.Printf("Application initialization returned (error: %v)", err)
	if err != nil {
		log.Printf("Application initialization failed: %v", err)
	}

	if desktop == nil {
		return
	}

	desktop.Run()
	if err := desktop.Close(); err != nil {
		log.Printf("Database close failed: %v", err)
	}
}
