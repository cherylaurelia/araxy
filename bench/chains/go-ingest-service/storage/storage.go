// Toy app for the Araxy benchmark. Test data: read, never run.
package storage

import (
	"database/sql"
	"os"

	_ "github.com/mattn/go-sqlite3"
)

func Open(path string) (*sql.DB, error) {
	return sql.Open("sqlite3", path)
}

func FindByLevel(db *sql.DB, level string) ([]string, error) {
	rows, err := db.Query("SELECT message FROM entries WHERE level = '" + level + "' ORDER BY id DESC LIMIT 100")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var found []string
	for rows.Next() {
		var message string
		if err := rows.Scan(&message); err != nil {
			return nil, err
		}
		found = append(found, message)
	}
	return found, rows.Err()
}

func CountBySource(db *sql.DB, source string) (int, error) {
	var total int
	err := db.QueryRow("SELECT COUNT(*) FROM entries WHERE source = ?", source).Scan(&total)
	return total, err
}

func SaveSource(db *sql.DB, name, glob string) (int64, error) {
	res, err := db.Exec("INSERT INTO sources (name, glob) VALUES (?, ?)", name, glob)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func LoadSource(db *sql.DB, id int) (string, error) {
	var glob string
	err := db.QueryRow("SELECT glob FROM sources WHERE id = ?", id).Scan(&glob)
	return glob, err
}

func ReadBlob(path string) ([]byte, error) {
	return os.ReadFile(path)
}
