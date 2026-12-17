// A customer-owned service and its in-container health probe.
package main

import (
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"time"
)

func main() {
	if len(os.Args) >= 5 && os.Args[1] == "wave" {
		serveUnit(os.Args[2], os.Args[3], os.Args[4], os.Args[5:])
		return
	}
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
		w.Header().Set("X-Shop-Revision", os.Getenv("SHOP_REVISION"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"sku":"trial"}]}`))
	})
	server := http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	if server.ListenAndServe() != nil {
		os.Exit(1)
	}
}

// Each local process must reach its explicit predecessors before it can
// listen. A runtime peer, in contrast, is contacted only on a business call.
func serveUnit(name, address, peer string, requires []string) {
	local := func(address string) bool {
		v, err := netip.ParseAddrPort(address)
		return err == nil && v.Addr().IsLoopback()
	}
	client := &http.Client{Transport: &http.Transport{}, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ready := func(endpoint string) bool {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "http" || !local(u.Host) {
			return false
		}
		response, err := client.Get(endpoint)
		if err != nil {
			return false
		}
		response.Body.Close()
		return response.StatusCode == http.StatusNoContent
	}
	for _, predecessor := range requires {
		if !ready(predecessor) {
			os.Exit(2)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ready/"+name, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /call", func(w http.ResponseWriter, _ *http.Request) {
		if !ready(peer) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	server := http.Server{Addr: address, Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	if !local(address) || server.ListenAndServe() != nil {
		os.Exit(1)
	}
}
