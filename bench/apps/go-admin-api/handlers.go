// Toy app for the Araxy benchmark. Test data: read, never run.
package main

import (
	"fmt"
	"html"
	"net"
	"net/http"
	"os/exec"
)

var auditColumns = map[string]string{"time": "created_at", "actor": "actor_email", "action": "action"}

func (s *server) listAudit(w http.ResponseWriter, r *http.Request) {
	col, ok := auditColumns[r.URL.Query().Get("sort")]
	if !ok {
		col = "created_at"
	}
	rows, err := s.db.Query("SELECT action FROM audit_log ORDER BY " + col + " DESC LIMIT 100")
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var action string
		rows.Scan(&action)
		fmt.Fprintln(w, action)
	}
}

func pingHost(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput()
	w.Write(out)
}

func notice(w http.ResponseWriter, r *http.Request) {
	msg := r.URL.Query().Get("msg")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<div class=\"notice\">%s</div>", html.EscapeString(msg))
}

func deleteExport(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if err := removeExport(name); err != nil {
		http.Error(w, "delete failed", http.StatusInternalServerError)
		return
	}
}

func (s *server) listUsers(w http.ResponseWriter, r *http.Request) {
	sort := r.URL.Query().Get("sort")
	rows, err := s.db.Query(fmt.Sprintf("SELECT email FROM users ORDER BY %s", sort))
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var email string
		rows.Scan(&email)
		fmt.Fprintln(w, email)
	}
}

func checkHost(w http.ResponseWriter, r *http.Request) {
	ip := net.ParseIP(r.FormValue("ip"))
	if ip == nil {
		http.Error(w, "invalid address", http.StatusBadRequest)
		return
	}
	out, _ := exec.Command("ping", "-c", "1", ip.String()).CombinedOutput()
	w.Write(out)
}

func welcome(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<h1>Welcome back, %s</h1>", name)
}
