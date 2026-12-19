package cases

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const markSchema = "CREATE TABLE IF NOT EXISTS marks(id INTEGER PRIMARY KEY, category TEXT NOT NULL, note TEXT NOT NULL, fingerprint TEXT NOT NULL);"

type Mark struct {
	ID             int64
	Category, Note string
}

type MarkSummary struct {
	MarkCount  int
	Categories map[string]int
}

type savedMark struct {
	Mark
	Fingerprint string
}

func markSummary(ctx context.Context, tx *sql.Tx) (MarkSummary, error) {
	s := MarkSummary{Categories: map[string]int{}}
	rows, err := tx.QueryContext(ctx, "SELECT category,COUNT(*) FROM marks GROUP BY category")
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var category string
		var count int
		if err = rows.Scan(&category, &count); err != nil {
			return s, err
		}
		s.Categories[category] = count
		s.MarkCount += count
	}
	return s, rows.Err()
}

func blockMarks(ctx context.Context, tx *sql.Tx, b block, category string) (map[int64]*Mark, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id,category,note FROM marks WHERE id>=? AND id<?", b.first, b.first+int64(b.n))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]*Mark{}
	for rows.Next() {
		var m Mark
		if err = rows.Scan(&m.ID, &m.Category, &m.Note); err != nil {
			return nil, err
		}
		if category == "" || category == m.Category {
			out[m.ID] = &m
		}
	}
	return out, rows.Err()
}

// Match the original source, archive member, physical line and decoded event across reindexing.
func fingerprint(ctx context.Context, tx *sql.Tx, id int64) (string, error) {
	var b block
	var digest string
	err := tx.QueryRowContext(ctx, `SELECT b.id,first,b.n,member,sha FROM blocks b JOIN sources s ON s.id=b.source WHERE first<=? AND first+b.n>? ORDER BY b.id DESC LIMIT 1`, id, id).Scan(&b.id, &b.first, &b.n, &b.member, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return "", errors.New("evento inexistente")
	}
	if err != nil {
		return "", err
	}
	d, err := loadCols(ctx, tx, b, []string{"line", "raw"})
	if err != nil {
		return "", err
	}
	i := int(id - b.first)
	h := sha256.New()
	fmt.Fprintf(h, "%d\x00%s\x00%s\x00%s\x00%s", id, digest, b.member, d.get("line", i), d.get("raw", i))
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func putMark(ctx context.Context, tx *sql.Tx, m Mark, expected string) error {
	m.Category = strings.TrimSpace(m.Category)
	if m.ID < 1 || m.Category == "" || len(m.Category) > 96 || len(m.Note) > 4096 || strings.ContainsAny(m.Category, "\x00\n\r") {
		return errors.New("revisa la categoría y la nota del evento")
	}
	hash, err := fingerprint(ctx, tx, m.ID)
	if err != nil {
		return err
	}
	if expected != "" && hash != expected {
		return fmt.Errorf("la marca del evento %d no coincide con la fuente", m.ID)
	}
	_, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO marks VALUES(?,?,?,?)", m.ID, m.Category, m.Note, hash)
	return err
}

func SetMark(ctx context.Context, db *sql.DB, m Mark) (MarkSummary, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return MarkSummary{}, err
	}
	defer tx.Rollback()
	if m.ID > 0 && m.Category == "" && m.Note == "" {
		_, err = tx.ExecContext(ctx, "DELETE FROM marks WHERE id=?", m.ID)
	} else if _, err = tx.ExecContext(ctx, "UPDATE info SET name=name"); err == nil {
		err = putMark(ctx, tx, m, "")
	}
	if err != nil {
		return MarkSummary{}, err
	}
	s, err := markSummary(ctx, tx)
	if err != nil {
		return s, err
	}
	return s, tx.Commit()
}

func (s Store) exportMarks(ctx context.Context, z *zip.Writer, c Case) error {
	db, err := s.Open(c.ID)
	if err != nil {
		return err
	}
	defer db.Close()
	rows, err := db.QueryContext(ctx, "SELECT id,category,note,fingerprint FROM marks WHERE id<=? ORDER BY id", c.Total)
	if err != nil {
		return err
	}
	defer rows.Close()
	w, err := z.Create("marks.jsonl")
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	n := 0
	for rows.Next() {
		var m savedMark
		if err = rows.Scan(&m.ID, &m.Category, &m.Note, &m.Fingerprint); err != nil {
			return err
		}
		if err = enc.Encode(m); err != nil {
			return err
		}
		n++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if n != c.MarkCount {
		return errors.New("las marcas cambiaron durante la exportación, vuelve a intentarlo")
	}
	return nil
}

func importMarks(ctx context.Context, db *sql.DB, file *zip.File, count int) error {
	r, err := file.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	lines := bufio.NewScanner(r)
	var last int64
	for i := 0; i < count; i++ {
		var m savedMark
		if !lines.Scan() || json.Unmarshal(lines.Bytes(), &m) != nil {
			return errors.New("registro de marcas incompleto o no válido")
		}
		if m.ID <= last || len(m.Fingerprint) != 64 {
			return errors.New("marca dañada o duplicada")
		}
		if err = putMark(ctx, tx, m.Mark, m.Fingerprint); err != nil {
			return err
		}
		last = m.ID
	}
	if lines.Scan() || lines.Err() != nil {
		return errors.New("contenido inesperado al final de las marcas")
	}
	return tx.Commit()
}
