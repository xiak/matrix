// A customer-owned service and its in-container health probe.
package main

import (
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "check" {
		client := http.Client{Timeout: time.Second}
		response, err := client.Get("http://127.0.0.1:8080/health")
		if err != nil || response.StatusCode != http.StatusNoContent {
			os.Exit(1)
		}
		response.Body.Close()
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /catalog", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"sku":"trial"}]}`))
	})
	server := http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	if server.ListenAndServe() != nil {
		os.Exit(1)
	}
}
