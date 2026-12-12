
package main

import (
	"log"

	"github.com/nguyenhuucuongTC21B/SearchSerialsVKS/internal/app"
)

func main() {
	desktop, err := app.New()
	if err != nil {
		log.Fatal("Application initialization failed:", err)
	}

	defer desktop.Store.Close()

	desktop.Run()
}
