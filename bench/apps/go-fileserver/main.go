// Toy app for the Araxy benchmark. Test data: read, never run.
package main

import (
	"database/sql"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	_ "github.com/mattn/go-sqlite3"
)

const storageRoot = "/srv/files"

var db, _ = sql.Open("sqlite3", "/srv/files.db")

var landingPages = map[string]string{"home": "/", "files": "/files", "shared": "/shared"}

func handleDownload(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	http.ServeFile(w, r, filepath.Join(storageRoot, name))
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	target, ok := landingPages[r.URL.Query().Get("to")]
	if !ok {
		target = "/"
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func handleThumbnail(w http.ResponseWriter, r *http.Request) {
	name := filepath.Clean("/" + r.URL.Query().Get("file"))
	out, err := exec.Command("sh", "-c", "convert "+filepath.Join(storageRoot, name)+" -resize 128x128 png:-").Output()
	if err != nil {
		http.Error(w, "thumbnail failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Write(out)
}

func handleStats(w http.ResponseWriter, r *http.Request) {
	var n int
	err := db.QueryRow("SELECT COUNT(*) FROM files WHERE ext = ?", r.URL.Query().Get("ext")).Scan(&n)
	if err != nil {
		http.Error(w, "stats failed", http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(map[string]int{"count": n})
}

func handleImport(w http.ResponseWriter, r *http.Request) {
	src := r.FormValue("url")
	resp, err := http.Get(src)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	dst, err := os.CreateTemp(storageRoot, "import-*")
	if err != nil {
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	defer dst.Close()
	io.Copy(dst, resp.Body)
	json.NewEncoder(w).Encode(map[string]string{"id": filepath.Base(dst.Name())})
}

func handlePreview(w http.ResponseWriter, r *http.Request) {
	name := filepath.Clean("/" + r.URL.Query().Get("file"))
	http.ServeFile(w, r, filepath.Join(storageRoot, name))
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte("ok"))
}

func handleOwner(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	owner, err := lookupOwner(db, name)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"owner": owner})
}

func handleContinue(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if next == "" {
		next = "/files"
	}
	http.Redirect(w, r, next, http.StatusFound)
}

func handleChecksum(w http.ResponseWriter, r *http.Request) {
	name := filepath.Clean("/" + r.URL.Query().Get("file"))
	out, err := exec.Command("sha256sum", "--", filepath.Join(storageRoot, name)).Output()
	if err != nil {
		http.Error(w, "checksum failed", http.StatusInternalServerError)
		return
	}
	w.Write(out)
}

func main() {
	http.HandleFunc("/download", handleDownload)
	http.HandleFunc("/logout", handleLogout)
	http.HandleFunc("/thumbnail", handleThumbnail)
	http.HandleFunc("/stats", handleStats)
	http.HandleFunc("/import", handleImport)
	http.HandleFunc("/preview", handlePreview)
	http.HandleFunc("/healthz", handleHealth)
	http.HandleFunc("/owner", handleOwner)
	http.HandleFunc("/continue", handleContinue)
	http.HandleFunc("/checksum", handleChecksum)
	log.Fatal(http.ListenAndServe(":8080", nil))
}
