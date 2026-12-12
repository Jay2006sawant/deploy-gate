package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Jay2006sawant/deploy-gate/internal/gate"
	"github.com/Jay2006sawant/deploy-gate/internal/policy"
	"github.com/Jay2006sawant/deploy-gate/internal/webhook"
)

// newServer builds the HTTP server for the admission webhook.
func newServer(addr string, h http.Handler) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/validate", h)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

func serve(args []string, stderr io.Writer, v gate.Verifier) int {
	fl := flag.NewFlagSet("serve", flag.ContinueOnError)
	fl.SetOutput(stderr)
	policyPath := fl.String("policy", "", "policy file")
	cert := fl.String("cert", "", "TLS certificate file")
	key := fl.String("key", "", "TLS key file")
	addr := fl.String("addr", ":8443", "listen address")
	cosignPath := fl.String("cosign", "", "cosign binary")
	timeout := fl.Duration("timeout", 25*time.Second, "time allowed for each signature check")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if *policyPath == "" || *cert == "" || *key == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	p, err := policy.Load(*policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "deploy-gate: %v\n", err)
		return 2
	}
	if c, ok := v.(gate.Cosign); ok {
		c.Path, c.Timeout = *cosignPath, *timeout
		v = c
	}
	logger := log.New(os.Stdout, "deploy-gate: ", log.LstdFlags)
	srv := newServer(*addr, &webhook.Handler{Policy: p, Verifier: v, Log: logger})

	done := make(chan struct{})
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		close(done)
	}()
	logger.Printf("listening on %s", *addr)
	if err := srv.ListenAndServeTLS(*cert, *key); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "deploy-gate: %v\n", err)
		return 1
	}
	<-done
	return 0
}
