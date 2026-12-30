// Package demo contains only synthetic metadata and workflow fixtures; no credentials.
package demo

import (
	"embed"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/credgraph/credgraph/internal/credgraph"
	"gopkg.in/yaml.v3"
)

//go:embed *.yaml all:repos
var files embed.FS

// Materialize writes a NEW, isolated synthetic organization with fresh timestamps.
// Frozen fixtures remain unchanged; never point this at a real configuration.
func Materialize(dest string, now time.Time) error {
	if os.Mkdir(dest, 0700) != nil {
		return errors.New("demo destination must be a new directory with an existing parent")
	}
	anchor := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	shift := now.UTC().Sub(anchor)
	move := func(t time.Time) time.Time {
		if t.IsZero() {
			return t
		}
		return t.Add(shift)
	}
	return fs.WalkDir(files, ".", func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if path == "." {
			return nil
		}
		target := filepath.Join(dest, path)
		if d.IsDir() {
			return os.Mkdir(target, 0700)
		}
		b, e := files.ReadFile(path)
		if e != nil {
			return e
		}
		if strings.HasSuffix(path, "snapshot.yaml") {
			var s credgraph.Snapshot
			if yaml.Unmarshal(b, &s) != nil {
				return errors.New("invalid embedded metadata")
			}
			for i := range s.Secrets {
				s.Secrets[i].At = move(s.Secrets[i].At)
			}
			for i := range s.Credentials {
				m := &s.Credentials[i]
				m.VerifiedAt = move(m.VerifiedAt)
				m.ExpiresAt = move(m.ExpiresAt)
				m.LastUsedAt = move(m.LastUsedAt)
			}
			for i := range s.Packages {
				s.Packages[i].At = move(s.Packages[i].At)
			}
			for i := range s.Usage {
				s.Usage[i].At = move(s.Usage[i].At)
			}
			b, e = yaml.Marshal(s)
			if e != nil {
				return errors.New("cannot encode demo metadata")
			}
		}
		return os.WriteFile(target, b, 0600)
	})
}
