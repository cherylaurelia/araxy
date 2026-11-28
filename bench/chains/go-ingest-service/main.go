// Toy app for the Araxy benchmark. Test data: read, never run.
package main

import (
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"strconv"

	"ingestsvc/ingest"
	"ingestsvc/storage"
)

var db *sql.DB

func reply(w http.ResponseWriter, v any, err error) {
	if err != nil {
		http.Error(w, "request failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func searchLogs(w http.ResponseWriter, r *http.Request) {
	level := r.URL.Query().Get("level")
	messages, err := ingest.FilterEntries(db, level)
	reply(w, messages, err)
}

func countLogs(w http.ResponseWriter, r *http.Request) {
	source := r.URL.Query().Get("source")
	total, err := ingest.CountEntries(db, source)
	reply(w, map[string]int{"total": total}, err)
}

func downloadFile(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	data, err := ingest.LoadUpload(name)
	reply(w, map[string][]byte{"data": data}, err)
}

func fileSize(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	size, err := ingest.UploadSize(name)
	reply(w, map[string]int{"bytes": size}, err)
}

func checkFeed(w http.ResponseWriter, r *http.Request) {
	feed := r.FormValue("feed_url")
	size, err := ingest.ProbeFeed(feed)
	reply(w, map[string]int64{"bytes": size}, err)
}

func createSource(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	glob := r.FormValue("glob")
	id, err := ingest.RegisterSource(db, name, glob)
	reply(w, map[string]int64{"id": id}, err)
}

func adminExport(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.URL.Query().Get("source_id"))
	archive, err := ingest.ExportSource(db, id)
	reply(w, map[string]string{"archive": archive}, err)
}

func adminRotate(w http.ResponseWriter, r *http.Request) {
	codec := r.FormValue("codec")
	reply(w, map[string]bool{"rotated": true}, ingest.CompressSpool(codec))
}

func main() {
	db, _ = storage.Open("ingest.db")
	http.HandleFunc("/logs/search", searchLogs)
	http.HandleFunc("/logs/count", countLogs)
	http.HandleFunc("/files/download", downloadFile)
	http.HandleFunc("/files/size", fileSize)
	http.HandleFunc("/feeds/check", checkFeed)
	http.HandleFunc("/sources", createSource)
	http.HandleFunc("/admin/export", adminExport)
	http.HandleFunc("/admin/rotate", adminRotate)
	log.Fatal(http.ListenAndServe(":8080", nil))
}
