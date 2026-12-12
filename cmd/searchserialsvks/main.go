package main

import (
	"log"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/app"
)

func main() {
	desktop, err := app.New()
	if err != nil {
		log.Printf("Application initialization failed: %v", err)
	}

	if desktop == nil {
		return
	}

	if desktop.Store != nil {
		defer desktop.Store.Close()
	}

	desktop.Run()
}
