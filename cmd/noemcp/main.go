package main

import (
	"log"
	"net/http"
	"os"

	"github.com/EMN90909/NoeMCP/internal/noemcp"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8090"
	}
	cfg := noemcp.DefaultConfig()
	if d := os.Getenv("NOEMCP_DOMAIN"); d != "" {
		cfg.DefaultDomain = d
	}
	srv := noemcp.NewServer(cfg)

	if os.Getenv("NOEMCP_AUTO_TLS") == "true" || os.Getenv("NOEMCP_AUTO_TLS") == "selfsigned" {
		httpSrv := &http.Server{
			Addr:      ":" + port,
			Handler:   srv,
			TLSConfig: srv.TLSManager().TLSConfig(),
		}
		log.Printf("NoeMCP TLS tunnel server listening on :%s (domain=%s)", port, cfg.DefaultDomain)
		log.Fatal(httpSrv.ListenAndServeTLS("", ""))
	}

	log.Printf("NoeMCP tunnel server listening on :%s (domain=%s)", port, cfg.DefaultDomain)
	log.Fatal(http.ListenAndServe(":"+port, srv))
}
