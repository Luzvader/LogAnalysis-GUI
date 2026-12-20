// Package cases stores originals separately from the rebuildable column index.
package cases

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

type Case struct {
	MarkSummary
	ID        string
	Name      string
	Created   time.Time
	Sources   []Source
	Fields    []string
	Total     int64
	View      View
	StaleRule bool
}
type Source struct {
	ID, Name, SHA256 string
	Size, Count      int64
}
type View struct {
	Notes           string
	Columns, Charts []string
	Filter          Filter
	Rules           []Rule
	Raw             bool
	Order           string        `json:",omitempty"`
	DefaultOrder    string        `json:",omitempty"`
	Tabs            []AnalysisTab `json:",omitempty"`
	ActiveTab       string        `json:",omitempty"`
}
type AnalysisTab struct {
	ID, Name, Screen string
	Columns, Charts  []string
	Filter           Filter
	Raw              bool
	Order            string `json:",omitempty"`
}
type Rule struct {
	Name, Kind, Source string
	Author             string `json:",omitempty"`
}

var validID = regexp.MustCompile("^[a-z2-7]{26}$")
var validTabID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func NewID() string { return strings.ToLower(rand.Text()) }

type Store struct{ Root string }

func (s Store) indexPath(id string) (string, error) {
	if !validID.MatchString(id) {
		return "", errors.New("identificador de caso inválido")
	}
	p := filepath.Join(s.Root, id, "index.db")
	_, err := os.Stat(p)
	return p, err
}

func (s Store) CheckCase(id string) error {
	_, err := s.indexPath(id)
	return err
}

func (s Store) Open(id string) (*sql.DB, error) {
	p, err := s.indexPath(id)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", filepath.ToSlash(p)+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=cache_size(-16384)")
	if err == nil {
		db.SetMaxOpenConns(3)
		// Also upgrades local cases created before event marks were introduced.
		if _, err = db.Exec(markSchema + timelineSchema); err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, err
}

func (s Store) Create(ctx context.Context, name string, view View, load func(string, *sql.DB) error) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 240 {
		return "", errors.New("nombre vacío o demasiado largo")
	}
	id := NewID()
	tmp, err := os.MkdirTemp(s.Root, ".new-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	db, err := sql.Open("sqlite", filepath.ToSlash(filepath.Join(tmp, "index.db")))
	if err != nil {
		return "", err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	_, err = db.ExecContext(ctx, `
 PRAGMA journal_mode=WAL;
 CREATE TABLE info(name TEXT, created TEXT, view BLOB);
 CREATE TABLE sources(id TEXT PRIMARY KEY, name TEXT, sha TEXT, size INTEGER, n INTEGER);
 CREATE TABLE fields(name TEXT PRIMARY KEY);
 CREATE TABLE blocks(id INTEGER PRIMARY KEY, source TEXT, member TEXT, first INTEGER,n INTEGER,lo INTEGER,hi INTEGER);
 CREATE TABLE cols(block INTEGER,k TEXT,data BLOB,PRIMARY KEY(block,k)) WITHOUT ROWID;
 CREATE TABLE matches(rule TEXT,block INTEGER,mask BLOB,PRIMARY KEY(rule,block)) WITHOUT ROWID;
 CREATE TABLE runs(rule TEXT PRIMARY KEY, upto INTEGER,count INTEGER);
 `+markSchema+timelineSchema+"INSERT INTO timeline_complete VALUES(1);")
	if err != nil {
		return "", err
	}
	buf, err := encodeView(view)
	if err != nil {
		return "", err
	}
	if _, err = db.ExecContext(ctx, "INSERT INTO info VALUES(?,?,?)", name, time.Now().UTC().Format(time.RFC3339Nano), buf); err != nil {
		return "", err
	}
	if load != nil {
		if err = load(tmp, db); err != nil {
			return "", err
		}
	}
	if err = db.Close(); err != nil {
		return "", err
	}
	return id, os.Rename(tmp, filepath.Join(s.Root, id))
}

func Info(ctx context.Context, db *sql.DB, id string) (c Case, err error) {
	c.ID = id
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return c, err
	}
	defer tx.Rollback()
	var data []byte
	var created string
	if err = tx.QueryRowContext(ctx, "SELECT * FROM info").Scan(&c.Name, &created, &data); err != nil {
		return
	}
	if c.Created, err = time.Parse(time.RFC3339Nano, created); err != nil {
		return
	}
	if err = json.Unmarshal(data, &c.View); err != nil {
		return
	}
	if c.MarkSummary, err = markSummary(ctx, tx); err != nil {
		return
	}
	rows, err := tx.QueryContext(ctx, "SELECT * FROM sources ORDER BY rowid")
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var src Source
		if err = rows.Scan(&src.ID, &src.Name, &src.SHA256, &src.Size, &src.Count); err != nil {
			return
		}
		c.Sources = append(c.Sources, src)
		c.Total += src.Count
	}
	if err = rows.Err(); err != nil {
		return
	}
	stale := make(map[string]bool)
	for _, filter := range c.View.filters() {
		if filter.Rule == "" {
			continue
		}
		missing, checked := stale[filter.Rule]
		if !checked {
			if err = tx.QueryRowContext(ctx, "SELECT NOT EXISTS(SELECT 1 FROM runs WHERE rule=? AND upto=?)", filter.Rule, c.Total).Scan(&missing); err != nil {
				return
			}
			stale[filter.Rule] = missing
		}
		if missing {
			c.StaleRule = true
			filter.Rule = ""
		}
	}
	rows, err = tx.QueryContext(ctx, "SELECT name FROM fields ORDER BY name")
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		if err = rows.Scan(&key); err != nil {
			return
		}
		c.Fields = append(c.Fields, key)
	}
	return c, rows.Err()
}

func (v *View) filters() []*Filter {
	filters := make([]*Filter, 0, len(v.Tabs)+1)
	filters = append(filters, &v.Filter)
	for i := range v.Tabs {
		filters = append(filters, &v.Tabs[i].Filter)
	}
	return filters
}

func validAnalysis(columns, charts []string, f Filter) bool {
	return len(columns) <= maxFields && len(charts) <= 12 && len(f.Equals) <= 64 &&
		f.From >= -62135596800 && f.To >= -62135596800 && f.From <= 253402300799 && f.To <= 253402300799
}

func validOrder(order string) bool {
	return order == "" || order == "ingest" || order == chronologicalOrder
}

func encodeView(v View) ([]byte, error) {
	if len(v.Tabs) > 32 || !validOrder(v.Order) || !validOrder(v.DefaultOrder) || !validAnalysis(v.Columns, v.Charts, v.Filter) {
		return nil, errors.New("vista fuera de los límites permitidos")
	}
	seen := make(map[string]bool, len(v.Tabs))
	for _, tab := range v.Tabs {
		if !validTabID.MatchString(tab.ID) || seen[tab.ID] || tab.Name == "" || tab.Name != strings.TrimSpace(tab.Name) ||
			utf8.RuneCountInString(tab.Name) > 60 || strings.ContainsFunc(tab.Name, unicode.IsControl) ||
			(tab.Screen != "search" && tab.Screen != "board") || !validOrder(tab.Order) || !validAnalysis(tab.Columns, tab.Charts, tab.Filter) {
			return nil, errors.New("pestaña de análisis no válida")
		}
		seen[tab.ID] = true
		if tab.ID == v.ActiveTab {
			v.Columns, v.Charts, v.Filter, v.Raw, v.Order = tab.Columns, tab.Charts, tab.Filter, tab.Raw, tab.Order
		}
	}
	if (len(v.Tabs) != 0 || v.ActiveTab != "") && !seen[v.ActiveTab] {
		return nil, errors.New("pestaña activa no válida")
	}
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(data) > 2<<20 {
		return nil, fmt.Errorf("vista demasiado grande")
	}
	return data, nil
}

func Save(ctx context.Context, db *sql.DB, v View) error {
	data, err := encodeView(v)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, "UPDATE info SET view=?", data)
	return err
}
