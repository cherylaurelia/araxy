// Toy app for the Araxy benchmark. Test data: read, never run.
package main

import (
	"database/sql"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	_ "github.com/lib/pq"
)

const exportDir = "/var/lib/dashboard/exports"

type server struct {
	db *sql.DB
}

func main() {
	db, err := sql.Open("postgres", "postgres://dashboard@localhost/dashboard?sslmode=disable")
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(http.ListenAndServe(":8080", (&server{db: db}).routes()))
}

func (s *server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/users", s.listUsers)
	mux.HandleFunc("/admin/audit", s.listAudit)
	mux.HandleFunc("/admin/welcome", welcome)
	mux.HandleFunc("/admin/notice", notice)
	mux.HandleFunc("/admin/ping", pingHost)
	mux.HandleFunc("/admin/check", checkHost)
	mux.HandleFunc("/admin/exports/delete", deleteExport)
	mux.HandleFunc("/admin/exports/download", downloadExport)
	mux.HandleFunc("/logout", logout)
	return mux
}

func removeExport(name string) error {
	return os.Remove(filepath.Join(exportDir, name))
}

func logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "", Path: "/", MaxAge: -1})
	next := r.URL.Query().Get("next")
	http.Redirect(w, r, next, http.StatusFound)
}

func downloadExport(w http.ResponseWriter, r *http.Request) {
	path := filepath.Join(exportDir, r.URL.Query().Get("name"))
	if !strings.HasPrefix(path, exportDir+string(os.PathSeparator)) {
		http.Error(w, "invalid name", http.StatusBadRequest)
		return
	}
	http.ServeFile(w, r, path)
}
