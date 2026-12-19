package cases

import (
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Luzvader/LogAnalysis-GUI/internal/firewall"
	"github.com/Luzvader/LogAnalysis-GUI/internal/workbook"
	"github.com/klauspost/compress/s2"
)

const (
	maxRows         = 4096
	maxFields       = 4096
	maxBytes  int64 = 256 << 30
)

type block struct {
	id, first, lo, hi int64
	source, member    string
	n                 int
}
type column struct {
	buf []byte
	n   int
}

func (c *column) add(i int, s string) {
	for ; c.n < i; c.n++ {
		c.buf = append(c.buf, 0)
	}
	c.buf = binary.AppendUvarint(c.buf, uint64(len(s)+1))
	c.buf = append(c.buf, s...)
	c.n++
}
func stamp(s string) int64 {
	if s == "" {
		return 0
	}
	for _, layout := range []string{
		time.RFC3339Nano, "2006-01-02 15:04:05", "2006/01/02 15:04:05", "2006-01-02T15:04:05",
		"2006-01-02 15:04:05 -0700", "2006-01-02 15:04:05-07:00", "2006-01-02T15:04:05-0700",
		"Jan _2 2006 15:04:05", "Jan _2 2006 15:04:05:", "2006-01-02 15:04:05 UTC",
	} {
		if t, e := time.Parse(layout, s); e == nil {
			return t.Unix()
		}
	}
	if v, e := strconv.ParseInt(s, 10, 64); e == nil && v > 0 && len(s) >= 10 {
		for v >= 1e11 {
			v /= 1000
		}
		return v
	}
	return 0
}

type indexer struct {
	ctx          context.Context
	tx           *sql.Tx
	put          *sql.Stmt
	source       string
	first, count int64
	keys         map[string]bool
}

func (ix *indexer) parse(r io.Reader, member string) error {
	cols := make(map[string]*column)
	var n, size int
	var lo, hi int64
	add := func(key string, value string) {
		c := cols[key]
		if c == nil {
			c = &column{}
			cols[key] = c
		}
		c.add(n, value)
		size += len(value) + 1
	}
	flush := func() error {
		if n == 0 {
			return nil
		}
		res, err := ix.tx.ExecContext(ix.ctx, "INSERT INTO blocks(source,member,first,n,lo,hi) VALUES(?,?,?,?,?,?)", ix.source, member, ix.first+ix.count, n, lo, hi)
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		var buf []byte
		for k, c := range cols {
			buf = s2.Encode(buf[:cap(buf)], c.buf)
			if _, err = ix.put.ExecContext(ix.ctx, id, k, buf); err != nil {
				return err
			}
		}
		ix.count += int64(n)
		n, size, lo, hi = 0, 0, 0, 0
		clear(cols)
		return nil
	}
	err := firewall.Parse(r, func(ev firewall.Event) error {
		if err := ix.ctx.Err(); err != nil {
			return err
		}
		if strings.IndexByte(ev.Raw, 0) >= 0 {
			return errors.New("datos binarios no reconocidos")
		}
		add("raw", ev.Raw)
		add("line", strconv.FormatInt(ev.Line, 10))
		add("fvendor", ev.Vendor)
		if t := stamp(ev.Fields["timestamp"]); t != 0 {
			if lo == 0 || lo > t {
				lo = t
			}
			if hi == 0 || hi < t {
				hi = t
			}
			add("ts", strconv.FormatInt(t, 10))
		}
		for k, v := range ev.Fields {
			if k == "vendor" {
				if v == ev.Vendor {
					continue
				}
				k = "original.vendor"
				for {
					if _, exists := ev.Fields[k]; !exists {
						break
					}
					k = "original." + k
				}
			}
			if k == "" || len(k) > 512 || strings.IndexByte(k, 0) >= 0 {
				return errors.New("nombre de campo no admitido")
			}
			if !ix.keys[k] {
				if len(ix.keys) >= maxFields {
					return errors.New("demasiados campos por caso")
				}
				ix.keys[k] = true
			}
			add("f"+k, v)
		}
		n++
		if n >= maxRows || size >= 4<<20 || n*len(cols) >= 512*1024 {
			return flush()
		}
		return nil
	})
	if err != nil {
		return err
	}
	return flush()
}

func (ix *indexer) read(f *os.File, length int64, name string) error {
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	b := bufio.NewReader(f)
	sig, _ := b.Peek(4)
	switch {
	case len(sig) >= 2 && sig[0] == 0x1f && sig[1] == 0x8b:
		z, err := gzip.NewReader(b)
		if err != nil {
			return err
		}
		defer z.Close()
		r := &io.LimitedReader{R: z, N: maxBytes + 1}
		if err = ix.parse(r, ""); err != nil {
			return err
		}
		if r.N == 0 {
			return errors.New("GZip expandido supera 256 GiB")
		}
		return nil
	case string(sig) == "PK\x03\x04":
		z, err := zip.NewReader(f, length)
		if err != nil {
			return err
		}
		remaining := uint64(maxBytes)
		if len(z.File) > 10000 {
			return errors.New("demasiados archivos en ZIP")
		}
		for _, entry := range z.File {
			if entry.UncompressedSize64 > remaining {
				return errors.New("ZIP expandido supera 256 GiB")
			}
			remaining -= entry.UncompressedSize64
			if entry.Name == "xl/workbook.xml" {
				return workbook.Parse(ix.ctx, z, func(sheet string, r io.Reader) error { return ix.parse(r, sheet) })
			}
		}
		for _, entry := range z.File {
			if entry.FileInfo().IsDir() {
				continue
			}
			if entry.Name == "manifest.json" {
				return errors.New("usa Importar caso para los paquetes de casos")
			}
			r, err := entry.Open()
			if err != nil {
				return err
			}
			err = ix.parse(r, entry.Name)
			r.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", entry.Name, err)
			}
		}
		return nil
	default:
		return ix.parse(b, "")
	}
}

type checkedReader struct {
	ctx context.Context
	r   io.Reader
}

func (r checkedReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Add publishes the index and its source together, or removes the unfinished copy.
func Add(ctx context.Context, dir string, db *sql.DB, name string, r io.Reader, want string) (src Source, err error) {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	if name == "" || name == "." || len(name) > 512 {
		return src, errors.New("nombre de fuente inválido")
	}
	src.Name = name
	src.ID = NewID()
	path := filepath.Join(dir, src.ID+".bin")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return src, err
	}
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(path)
		}
	}()
	h := sha256.New()
	src.Size, err = io.CopyBuffer(io.MultiWriter(f, h), io.LimitReader(checkedReader{ctx, r}, maxBytes+1), make([]byte, 256<<10))
	if err != nil {
		return
	}
	if src.Size > maxBytes {
		return src, errors.New("máximo 256 GiB por fuente")
	}
	if err = f.Sync(); err != nil {
		return
	}
	src.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
	if want != "" && want != src.SHA256 {
		return src, errors.New("SHA-256 de la evidencia incorrecto")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	defer tx.Rollback()
	ix := indexer{ctx: ctx, tx: tx, source: src.ID, keys: map[string]bool{"vendor": true}}
	if _, err = tx.ExecContext(ctx, "UPDATE info SET name=name"); err != nil {
		return
	}
	var totalBytes, sourceCount int64
	if err = tx.QueryRowContext(ctx, "SELECT COALESCE(SUM(n),0)+1, COALESCE(SUM(size),0), COUNT(*) FROM sources").Scan(&ix.first, &totalBytes, &sourceCount); err != nil {
		return
	}
	if totalBytes+src.Size > maxBytes || sourceCount >= 10000 {
		return src, errors.New("máximo 256 GiB de originales y 10 000 fuentes por caso")
	}
	rows, err := tx.QueryContext(ctx, "SELECT name FROM fields")
	if err != nil {
		return
	}
	for rows.Next() {
		var key string
		if err = rows.Scan(&key); err != nil {
			rows.Close()
			return
		}
		ix.keys[key] = true
	}
	if err = rows.Err(); err != nil {
		return
	}
	ix.put, err = tx.PrepareContext(ctx, "INSERT INTO cols VALUES(?,?,?)")
	if err != nil {
		return
	}
	defer ix.put.Close()
	if err = ix.read(f, src.Size, name); err != nil {
		return
	}
	src.Count = ix.count
	if src.Count == 0 {
		return src, errors.New("sin registros reconocibles")
	}
	for k := range ix.keys {
		if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO fields VALUES(?)", k); err != nil {
			return
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO sources VALUES(?,?,?,?,?)", src.ID, name, src.SHA256, src.Size, src.Count); err != nil {
		return
	}
	err = tx.Commit()
	return
}
