package cases

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/klauspost/compress/s2"
	"slices"
	"strconv"
	"strings"
)

type Filter struct {
	Marked             bool
	Category           string
	Text, Source, Rule string
	Member             string `json:",omitempty"`
	Equals             map[string]string
	From, To           int64
}

type Member struct {
	Name  string
	Count int64
}

func SourceMembers(ctx context.Context, db *sql.DB, source string) ([]Member, error) {
	rows, err := db.QueryContext(ctx, "SELECT member,SUM(n) FROM blocks WHERE source=? AND member<>'' GROUP BY member ORDER BY member", source)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	members := []Member{}
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.Name, &m.Count); err != nil {
			return nil, err
		}
		members = append(members, m)
	}
	return members, rows.Err()
}

type Query struct {
	Filter Filter
	After  int64
	Order  string
	Charts []string
}
type Row struct {
	Undated             bool  `json:",omitempty"`
	Mark                *Mark `json:",omitempty"`
	ID, Line            int64
	Source, Member, Raw string
	Fields              map[string]string
}
type Page struct {
	Rows []Row
	More bool
}
type Summary struct {
	Total, Undated, Start, Step int64
	Bins                        [96]int64
	Counts                      map[string]map[string]int64
	Limited                     map[string]bool
}

type batch map[string][]string

// Field values are decoded UTF-8. Preserve empty strings separately from missing cells.
const absent = "\xff"

func (d batch) get(key string, i int) string {
	if v := d[key]; i < len(v) && v[i] != absent {
		return v[i]
	}
	return ""
}
func (d batch) event(i int) map[string]string {
	fields := map[string]string{}
	for k, v := range d {
		if k[0] == 'f' && i < len(v) && v[i] != absent {
			fields[k[1:]] = v[i]
		}
	}
	return fields
}

func loadCols(ctx context.Context, tx *sql.Tx, b block, keys []string) (batch, error) {
	query := "SELECT k,data FROM cols WHERE block=?"
	args := []any{b.id}
	if len(keys) > 0 {
		query += " AND k IN (?" + strings.Repeat(",?", len(keys)-1) + ")"
		for _, k := range keys {
			args = append(args, k)
		}
	}
	rows, e := tx.QueryContext(ctx, query, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	d := batch{}
	for rows.Next() {
		var k string
		var buf []byte
		if e = rows.Scan(&k, &buf); e != nil {
			return nil, e
		}
		decoded, err := s2.Decode(nil, buf)
		if err != nil {
			return nil, err
		}
		items := make([]string, 0, b.n)
		for len(decoded) > 0 {
			size, n := binary.Uvarint(decoded)
			if n <= 0 || size > uint64(len(decoded)-n)+1 || len(items) >= b.n {
				return nil, errors.New("índice dañado")
			}
			decoded = decoded[n:]
			if size == 0 {
				items = append(items, absent)
				continue
			}
			items = append(items, string(decoded[:size-1]))
			decoded = decoded[size-1:]
		}
		d[k] = items
	}
	return d, rows.Err()
}

var done = errors.New("page complete")

func validateQuery(ctx context.Context, tx *sql.Tx, q Query) error {
	f := q.Filter
	if len(f.Equals) > 64 || len(q.Charts) > 12 {
		return errors.New("demasiados campos en la consulta")
	}
	if f.Rule == "" {
		return nil
	}
	var stale bool
	err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM runs WHERE rule=? AND upto<(SELECT SUM(n) FROM sources))", f.Rule).Scan(&stale)
	if err == nil && stale {
		return errors.New("hay fuentes nuevas, vuelve a ejecutar la regla en Detecciones")
	}
	return err
}

func matchesFields(d batch, i int, equals map[string]string, needle string) bool {
	for k, v := range equals {
		if col := d["f"+k]; i >= len(col) || col[i] == absent || col[i] != v {
			return false
		}
	}
	return needle == "" || strings.Contains(strings.ToLower(d.get("raw", i)), needle)
}

func walk(ctx context.Context, tx *sql.Tx, q Query, keys []string, visit func(block, batch, []int) error) error {
	f := q.Filter
	if err := validateQuery(ctx, tx, q); err != nil {
		return err
	}
	query := "SELECT b.id,source,member,first,n,lo,hi"
	if f.Rule != "" {
		query += ",mask FROM blocks b JOIN matches m ON m.block=b.id AND m.rule=?"
	} else {
		query += " FROM blocks b"
	}
	query += " WHERE first+n>?"
	var args []any
	if f.Rule != "" {
		args = append(args, f.Rule)
	}
	args = append(args, q.After+1)
	marked := f.Marked || f.Category != ""
	if marked {
		query += " AND EXISTS (SELECT 1 FROM marks WHERE id>=b.first AND id<b.first+b.n)"
	}
	if f.Source != "" {
		query += " AND source=?"
		args = append(args, f.Source)
	}
	if f.Member != "" {
		query += " AND member=?"
		args = append(args, f.Member)
	}
	if f.From != 0 {
		query += " AND hi>=?"
		args = append(args, f.From)
	}
	if f.To != 0 {
		query += " AND lo<=?"
		args = append(args, f.To)
	}
	query += " ORDER BY b.id"
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	if keys != nil {
		if f.From != 0 || f.To != 0 {
			keys = append(keys, "ts")
		}
		if f.Text != "" {
			keys = append(keys, "raw")
		}
		for k := range f.Equals {
			keys = append(keys, "f"+k)
		}
	}
	needle := strings.ToLower(f.Text)
	for rows.Next() {
		var b block
		var mask []byte
		dest := []any{&b.id, &b.source, &b.member, &b.first, &b.n, &b.lo, &b.hi}
		if f.Rule != "" {
			dest = append(dest, &mask)
		}
		if err = rows.Scan(dest...); err != nil {
			return err
		}
		var marks map[int64]*Mark
		if marked {
			marks, err = blockMarks(ctx, tx, b, f.Category)
			if err != nil {
				return err
			}
			if len(marks) == 0 {
				continue
			}
		}
		d, e := loadCols(ctx, tx, b, keys)
		if e != nil {
			return e
		}
		selected := make([]int, 0, b.n)
		for i := 0; i < b.n; i++ {
			if marked && marks[b.first+int64(i)] == nil {
				continue
			}
			if b.first+int64(i) <= q.After || f.Rule != "" && (i >= len(mask) || mask[i] == 0) {
				continue
			}
			if f.From != 0 || f.To != 0 {
				t, err := strconv.ParseInt(d.get("ts", i), 10, 64)
				if err != nil || f.From != 0 && t < f.From || f.To != 0 && t > f.To {
					continue
				}
			}
			if !matchesFields(d, i, f.Equals, needle) {
				continue
			}
			selected = append(selected, i)
		}
		if len(selected) > 0 {
			if err = visit(b, d, selected); err != nil {
				return err
			}
		}
	}
	return rows.Err()
}

func (p *Page) limitReached(size int) bool {
	p.More = len(p.Rows) >= 100 || size > 2<<20
	return p.More
}

func (p *Page) appendRow(b block, d batch, i int, mark *Mark, undated bool, size *int) {
	line, _ := strconv.ParseInt(d.get("line", i), 10, 64)
	row := Row{Undated: undated, Mark: mark, ID: b.first + int64(i), Line: line,
		Source: b.source, Member: b.member, Raw: d.get("raw", i), Fields: d.event(i)}
	*size += len(row.Raw)
	for k, v := range row.Fields {
		*size += len(k) + len(v)
	}
	p.Rows = append(p.Rows, row)
}

func Search(ctx context.Context, db *sql.DB, q Query) (p Page, err error) {
	if !validOrder(q.Order) {
		return p, errors.New("orden de registros no válido")
	}
	if q.Order == chronologicalOrder || q.Filter.From != 0 || q.Filter.To != 0 {
		if err = ensureTimeline(ctx, db); err != nil {
			return
		}
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return
	}
	defer tx.Rollback()
	if q.Order == chronologicalOrder {
		return searchTimeline(ctx, tx, q)
	}
	size := 0
	err = walk(ctx, tx, q, []string{"line"}, func(b block, _ batch, sel []int) error {
		d, e := loadCols(ctx, tx, b, nil)
		if e != nil {
			return e
		}
		marks, e := blockMarks(ctx, tx, b, "")
		if e != nil {
			return e
		}
		for _, i := range sel {
			undated := d.get("ts", i) == ""
			if undated && d.get("ftimestamp", i) != "" {
				_, valid := eventTime(d.get("ftimestamp", i))
				undated = !valid
			}
			if p.limitReached(size) {
				return done
			}
			p.appendRow(b, d, i, marks[b.first+int64(i)], undated, &size)
		}
		return nil
	})
	if err == done {
		err = nil
	}
	return
}

func Summarize(ctx context.Context, db *sql.DB, q Query) (s Summary, err error) {
	if q.Order == chronologicalOrder || q.Filter.From != 0 || q.Filter.To != 0 {
		if err = ensureTimeline(ctx, db); err != nil {
			return
		}
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return
	}
	defer tx.Rollback()
	q.After = 0
	var hi int64
	if err = tx.QueryRowContext(ctx, `SELECT coalesce(min(lo),0),coalesce(max(hi),0)
		FROM blocks WHERE (lo!=0 OR hi!=0 OR EXISTS (SELECT 1 FROM cols WHERE block=blocks.id AND k='ts'))
		AND (?='' OR source=?) AND (?='' OR member=?)`,
		q.Filter.Source, q.Filter.Source, q.Filter.Member, q.Filter.Member).Scan(&s.Start, &hi); err != nil {
		return
	}
	if q.Filter.From != 0 {
		s.Start = max(s.Start, q.Filter.From)
	}
	if q.Filter.To != 0 {
		hi = min(hi, q.Filter.To)
	}
	s.Step = max(1, (hi-s.Start)/int64(len(s.Bins))+1)
	s.Counts = map[string]map[string]int64{}
	s.Limited = map[string]bool{}
	keys := []string{"ts"}
	for _, k := range q.Charts {
		keys = append(keys, "f"+k)
		s.Counts[k] = map[string]int64{}
	}
	err = walk(ctx, tx, q, keys, func(b block, d batch, sel []int) error {
		for _, i := range sel {
			s.Total++
			t, err := strconv.ParseInt(d.get("ts", i), 10, 64)
			if bin := (t - s.Start) / s.Step; err == nil && bin >= 0 && bin < int64(len(s.Bins)) {
				s.Bins[bin]++
			} else {
				s.Undated++
			}
			for k, values := range s.Counts {
				if s.Limited[k] {
					continue
				}
				v := d.get("f"+k, i)
				if v == "" {
					continue
				}
				// Do not report approximate counts as exact when cardinality is excessive.
				if len(v) > 256 || (len(values) >= 100000 && values[v] == 0) {
					s.Limited[k] = true
					clear(values)
					continue
				}
				values[v]++
			}
		}
		return nil
	})
	for _, values := range s.Counts {
		names := make([]string, 0, len(values))
		for k := range values {
			names = append(names, k)
		}
		slices.SortFunc(names, func(a, b string) int {
			if values[a] == values[b] {
				return strings.Compare(a, b)
			}
			if values[a] > values[b] {
				return -1
			}
			return 1
		})
		for _, k := range names[min(len(names), 12):] {
			delete(values, k)
		}
	}
	return
}

func Run(ctx context.Context, db *sql.DB, r Rule, match func(string, map[string]string) (bool, error)) (int64, error) {
	if strings.TrimSpace(r.Name) == "" || len(r.Name) > 160 {
		return 0, fmt.Errorf("nombre de regla inválido")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM matches WHERE rule=?", r.Name); err != nil {
		return 0, err
	}
	var count, upto int64
	// YARA scans only the original bytes. Skip decompression of field columns
	// and construction of the per-event map on large cases.
	var keys []string
	if strings.EqualFold(r.Kind, "yara") {
		keys = []string{"raw"}
	}
	err = walk(ctx, tx, Query{}, keys, func(b block, d batch, sel []int) error {
		mask := make([]byte, b.n)
		found := false
		for _, i := range sel {
			if e := ctx.Err(); e != nil {
				return e
			}
			var fields map[string]string
			if keys == nil {
				fields = d.event(i)
			}
			ok, e := match(d.get("raw", i), fields)
			if e != nil {
				return e
			}
			if ok {
				count++
				mask[i] = 1
				found = true
			}
		}
		upto = b.first + int64(b.n) - 1
		if found {
			_, e := tx.ExecContext(ctx, "INSERT INTO matches VALUES(?,?,?)", r.Name, b.id, mask)
			return e
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT OR REPLACE INTO runs VALUES(?,?,?)", r.Name, upto, count); err != nil {
		return 0, err
	}
	return count, tx.Commit()
}
