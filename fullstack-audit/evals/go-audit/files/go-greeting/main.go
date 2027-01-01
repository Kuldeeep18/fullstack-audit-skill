package main

import (
	"log"
	"net/http"
	"text/template"
	"time"
)

var greeting = template.Must(template.New("hello").Parse(`<h1>Hello, {{.}}</h1>`))

func hello(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := greeting.Execute(w, r.URL.Query().Get("name")); err != nil {
		log.Print("could not render greeting")
	}
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /hello", hello)
	server := &http.Server{Addr: "127.0.0.1:9000", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}
