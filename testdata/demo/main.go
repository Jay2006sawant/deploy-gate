// A tiny HTTP service used only as the thing being deployed in the end-to-end test.
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
)

func main() {
	variant, _ := os.ReadFile("/variant")
	http.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	http.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, "demo %s", variant) })
	log.Fatal(http.ListenAndServe(":8080", nil))
}
