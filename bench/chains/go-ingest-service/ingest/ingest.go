// Toy app for the Araxy benchmark. Test data: read, never run.
package ingest

import (
	"database/sql"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"ingestsvc/storage"
)

const uploadRoot = "/var/lib/ingest/uploads"

var codecs = map[string]string{"gzip": "/usr/bin/gzip", "xz": "/usr/bin/xz", "zstd": "/usr/bin/zstd"}

func FilterEntries(db *sql.DB, level string) ([]string, error) {
	return storage.FindByLevel(db, strings.ToUpper(strings.TrimSpace(level)))
}

func CountEntries(db *sql.DB, source string) (int, error) {
	return storage.CountBySource(db, strings.TrimSpace(source))
}

func LoadUpload(name string) ([]byte, error) {
	return storage.ReadBlob(filepath.Join(uploadRoot, name))
}

func UploadSize(name string) (int, error) {
	full := filepath.Join(uploadRoot, name)
	if !strings.HasPrefix(full, uploadRoot+string(os.PathSeparator)) {
		return 0, errors.New("no such upload")
	}
	data, err := storage.ReadBlob(full)
	return len(data), err
}

func ProbeFeed(feed string) (int64, error) {
	return fetchSize(strings.TrimSpace(feed))
}

func fetchSize(target string) (int64, error) {
	resp, err := http.Get(target)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return io.Copy(io.Discard, resp.Body)
}

func RegisterSource(db *sql.DB, name, glob string) (int64, error) {
	return storage.SaveSource(db, strings.TrimSpace(name), glob)
}

func ExportSource(db *sql.DB, id int) (string, error) {
	glob, err := storage.LoadSource(db, id)
	if err != nil {
		return "", err
	}
	return buildArchive(glob)
}

func buildArchive(glob string) (string, error) {
	out := archiveName()
	cmd := exec.Command("sh", "-c", "tar -czf "+out+" "+glob)
	return out, cmd.Run()
}

func CompressSpool(codec string) error {
	bin, ok := codecs[codec]
	if !ok {
		return errors.New("unknown codec")
	}
	return runCodec(bin)
}

func runCodec(bin string) error {
	return exec.Command(bin, "-k", "/var/lib/ingest/spool/current.log").Run()
}

func archiveName() string {
	return "/var/lib/ingest/exports/export-" + time.Now().Format("20060102-150405") + ".tar.gz"
}
