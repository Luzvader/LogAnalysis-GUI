package cases

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type manifest struct {
	Version int
	Case    Case
}

func (s Store) Export(ctx context.Context, w io.Writer, c Case) error {
	z := zip.NewWriter(w)
	m, err := z.Create("manifest.json")
	if err != nil {
		return err
	}
	version := 1
	if c.MarkCount > 0 {
		version = 2
	}
	if err = json.NewEncoder(m).Encode(manifest{version, c}); err != nil {
		return err
	}
	if version == 2 {
		if err = s.exportMarks(ctx, z, c); err != nil {
			return err
		}
	}
	for _, src := range c.Sources {
		if !validID.MatchString(src.ID) {
			return errors.New("fuente inválida")
		}
		entry, err := z.Create("sources/" + src.ID)
		if err != nil {
			return err
		}
		f, err := os.Open(filepath.Join(s.Root, c.ID, src.ID+".bin"))
		if err != nil {
			return err
		}
		h := sha256.New()
		size, err := io.Copy(io.MultiWriter(entry, h), checkedReader{ctx, f})
		f.Close()
		if err != nil {
			return err
		}
		if size != src.Size || fmt.Sprintf("%x", h.Sum(nil)) != src.SHA256 {
			return errors.New("fuente modificada desde la ingesta")
		}
	}
	return z.Close()
}

func (s Store) Import(ctx context.Context, r io.Reader) (string, error) {
	file, e := os.CreateTemp(s.Root, ".import-")
	if e != nil {
		return "", e
	}
	defer os.Remove(file.Name())
	defer file.Close()
	// Leave room for ZIP overhead when original files are incompressible.
	const maxPackage = maxBytes + 1<<30
	size, e := io.Copy(file, io.LimitReader(checkedReader{ctx, r}, maxPackage+1))
	if e != nil {
		return "", e
	}
	if size > maxPackage {
		return "", errors.New("paquete superior a 257 GiB")
	}
	z, e := zip.NewReader(file, size)
	if e != nil {
		return "", e
	}
	if len(z.File) > 10002 {
		return "", errors.New("demasiadas fuentes")
	}
	entries := make(map[string]*zip.File)
	for _, f := range z.File {
		if entries[f.Name] != nil {
			return "", errors.New("entrada duplicada")
		}
		entries[f.Name] = f
	}
	mf := entries["manifest.json"]
	if mf == nil || mf.UncompressedSize64 > 16<<20 {
		return "", errors.New("manifiesto ausente o demasiado grande")
	}
	f, e := mf.Open()
	if e != nil {
		return "", e
	}
	data, e := io.ReadAll(io.LimitReader(f, 16<<20+1))
	f.Close()
	if e != nil {
		return "", e
	}
	var m manifest
	if json.Unmarshal(data, &m) != nil || (m.Version != 1 && m.Version != 2) || len(entries) != len(m.Case.Sources)+m.Version {
		return "", errors.New("paquete no compatible")
	}
	marks := entries["marks.jsonl"]
	if m.Version == 2 && (marks == nil || m.Case.MarkCount < 1 || marks.UncompressedSize64 > 1<<30) || m.Version == 1 && m.Case.MarkCount != 0 {
		return "", errors.New("lista de marcas no válida")
	}
	v := m.Case.View
	// Imported rules remain inert until the analyst explicitly runs them.
	filters := v.filters()
	for _, filter := range filters {
		filter.Rule = ""
	}
	return s.Create(ctx, m.Case.Name, v, func(dir string, db *sql.DB) error {
		remaining := uint64(maxBytes)
		sources := make(map[string]string, len(m.Case.Sources))
		for _, src := range m.Case.Sources {
			key := "sources/" + src.ID
			file := entries[key]
			if !validID.MatchString(src.ID) || file == nil || file.UncompressedSize64 > remaining || int64(file.UncompressedSize64) != src.Size || len(src.SHA256) != 64 {
				return errors.New("fuente o tamaño no válido")
			}
			remaining -= file.UncompressedSize64
			delete(entries, key)
			f, err := file.Open()
			if err != nil {
				return err
			}
			added, err := Add(ctx, dir, db, src.Name, f, src.SHA256)
			f.Close()
			if err != nil {
				return err
			}
			sources[src.ID] = added.ID
		}
		for _, filter := range filters {
			filter.Source = sources[filter.Source]
			if filter.Source == "" {
				filter.Member = ""
			}
		}
		if m.Version == 2 {
			if err := importMarks(ctx, db, marks, m.Case.MarkCount); err != nil {
				return err
			}
		}
		return Save(ctx, db, v)
	})
}

func (s Store) List(ctx context.Context) ([]Case, error) {
	entries, e := os.ReadDir(s.Root)
	if e != nil {
		return nil, e
	}
	out := []Case{}
	for _, d := range entries {
		if !d.IsDir() || !validID.MatchString(d.Name()) {
			continue
		}
		db, e := s.Open(d.Name())
		if e != nil {
			return nil, e
		}
		c, e := Info(ctx, db, d.Name())
		db.Close()
		if e != nil {
			return nil, e
		}
		c.View = View{}
		c.Categories = nil
		c.Sources = nil
		c.Fields = nil
		out = append(out, c)
	}
	return out, nil
}
