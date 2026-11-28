// Toy app for the Araxy benchmark. Test data: read, never run.
package main

import "database/sql"

func lookupOwner(db *sql.DB, name string) (string, error) {
	var owner string
	err := db.QueryRow("SELECT owner FROM files WHERE name = '" + name + "'").Scan(&owner)
	return owner, err
}
