package cases

import (
	"container/list"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/Luzvader/LogAnalysis-GUI/internal/firewall"
	"github.com/klauspost/compress/s2"
)

const chronologicalOrder = "chronological"
const undatedSecond = 1 << 62

const timelineSchema = `
 CREATE TABLE IF NOT EXISTS timeline(id INTEGER PRIMARY KEY, block INTEGER NOT NULL, sec INTEGER NOT NULL, nano INTEGER NOT NULL);
 CREATE INDEX IF NOT EXISTS timeline_order ON timeline(sec,nano,id);
 CREATE TABLE IF NOT EXISTS timeline_complete(ok INTEGER PRIMARY KEY);
`

type timelineTime [2]int64

func timelineKey(t time.Time, valid bool) timelineTime {
	if !valid {
		return timelineTime{undatedSecond, 0}
	}
	return timelineTime{t.Unix(), int64(t.Nanosecond())}
}

func indexTimes(ctx context.Context, tx *sql.Tx, block, first int64, times []timelineTime) error {
	keys, err := json.Marshal(times)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO timeline(id,block,sec,nano)
		SELECT ?+key, ?, value->>0, value->>1 FROM json_each(?)`, first, block, string(keys))
	return err
}

func ensureTimeline(ctx context.Context, db *sql.DB) error {
	const complete = "SELECT EXISTS(SELECT 1 FROM timeline_complete)"
	var ready bool
	if err := db.QueryRowContext(ctx, complete).Scan(&ready); err != nil || ready {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Serialize the legacy backfill with imports, including another server opening the same case.
	if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO timeline_complete VALUES(1)"); err != nil {
		return err
	}
	keys := []string{"ftimestamp", "ts"}
	zones := make(map[string][]string)
	fields, err := tx.QueryContext(ctx, "SELECT name FROM fields")
	if err != nil {
		return err
	}
	defer fields.Close()
	for fields.Next() {
		var name string
		if err := fields.Scan(&name); err != nil {
			return err
		}
		if kind := firewall.TimezoneField(name); kind != "" {
			keys = append(keys, "f"+name)
			zones[kind] = append(zones[kind], "f"+name)
		}
	}
	if err := fields.Err(); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,first,n FROM blocks b
		WHERE NOT EXISTS (SELECT 1 FROM timeline WHERE id=b.first) ORDER BY b.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	times := make([]timelineTime, 0, maxRows)
	for rows.Next() {
		var b block
		if err := rows.Scan(&b.id, &b.first, &b.n); err != nil {
			return err
		}
		d, err := loadCols(ctx, tx, b, keys)
		if err != nil {
			return err
		}
		times, err = backfillTimes(ctx, tx, b, d, zones, times)
		if err != nil {
			return err
		}
		times = times[:0]
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return tx.Commit()
}

func backfillTimes(ctx context.Context, tx *sql.Tx, b block, d batch, zones map[string][]string, times []timelineTime) ([]timelineTime, error) {
	var seconds column
	var lo, hi int64
	changed := false
	for i := range b.n {
		zone := ""
		for _, kind := range [...]string{"tz", "timezone"} {
			for _, k := range zones[kind] {
				if v := d.get(k, i); v != "" && v != "-" && v != "null" && (zone == "" || v < zone) {
					zone = v
				}
			}
			if zone != "" {
				break
			}
		}
		t, valid := eventTime(firewall.TimestampWithZone(d.get("ftimestamp", i), zone))
		times = append(times, timelineKey(t, valid))
		value := ""
		if valid {
			sec := t.Unix()
			if seconds.n == 0 || sec < lo {
				lo = sec
			}
			if seconds.n == 0 || sec > hi {
				hi = sec
			}
			value = strconv.FormatInt(sec, 10)
			seconds.add(i, value)
		}
		changed = changed || value != d.get("ts", i)
	}
	if changed {
		// Ingestion, activity and chronological searches must use the same second bounds.
		if _, err := tx.ExecContext(ctx, "UPDATE blocks SET lo=?,hi=? WHERE id=?", lo, hi, b.id); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO cols VALUES(?,'ts',?)", b.id, s2.Encode(nil, seconds.buf)); err != nil {
			return nil, err
		}
	}
	return times, indexTimes(ctx, tx, b.id, b.first, times)
}

type timelineBlock struct {
	b     block
	data  batch
	marks map[int64]*Mark
}

func searchTimeline(ctx context.Context, tx *sql.Tx, q Query) (p Page, err error) {
	f := q.Filter
	if err := validateQuery(ctx, tx, q); err != nil {
		return p, err
	}
	key := timelineTime{-1 << 62, 0}
	if q.After != 0 {
		if err := tx.QueryRowContext(ctx, "SELECT sec,nano FROM timeline WHERE id=?", q.After).Scan(&key[0], &key[1]); err != nil {
			if err == sql.ErrNoRows {
				return p, errors.New("página de registros no válida")
			}
			return p, err
		}
	}
	query := `SELECT t.id,t.sec,b.id,b.source,b.member,b.first,b.n FROM timeline t INDEXED BY timeline_order
		CROSS JOIN blocks b ON b.id=t.block WHERE (t.sec,t.nano,t.id)>(?,?,?)`
	args := []any{key[0], key[1], q.After}
	if f.From != 0 {
		query += " AND t.sec>=? AND t.sec<?"
		args = append(args, f.From, undatedSecond)
	}
	if f.To != 0 {
		query += " AND t.sec<=?"
		args = append(args, f.To)
	}
	if f.Source != "" {
		query += " AND b.source=?"
		args = append(args, f.Source)
	}
	if f.Member != "" {
		query += " AND b.member=?"
		args = append(args, f.Member)
	}
	if f.Rule != "" {
		query += " AND EXISTS (SELECT 1 FROM matches WHERE rule=? AND block=b.id)"
		args = append(args, f.Rule)
	}
	if f.Marked || f.Category != "" {
		query += " AND EXISTS (SELECT 1 FROM marks k WHERE k.id=t.id"
		if f.Category != "" {
			query += " AND k.category=?"
			args = append(args, f.Category)
		}
		query += ")"
	}
	rows, err := tx.QueryContext(ctx, query+" ORDER BY t.sec,t.nano,t.id", args...)
	if err != nil {
		return p, err
	}
	defer rows.Close()

	// Interleaved sources can revisit a block. Keep a bounded cache of decoded blocks.
	// Cache compact eligibility separately so selective queries rarely decode whole blocks.
	maskCache := make(map[int64][]uint64)
	var maskSlots [2048]int64
	nextSlot := 0
	var keys []string
	if f.Text != "" {
		keys = append(keys, "raw")
	}
	for field := range f.Equals {
		keys = append(keys, "f"+field)
	}
	cache := make(map[int64]*list.Element)
	lru := list.New()
	needle := strings.ToLower(f.Text)
	size := 0
	for rows.Next() {
		var id, sec int64
		var b block
		if err := rows.Scan(&id, &sec, &b.id, &b.source, &b.member, &b.first, &b.n); err != nil {
			return p, err
		}
		i := int(id - b.first)
		if i < 0 || i >= b.n {
			return p, errors.New("índice cronológico dañado")
		}
		if f.Rule != "" || len(keys) != 0 {
			mask, hit := maskCache[b.id]
			if !hit {
				mask, err = timelineMask(ctx, tx, b, f, needle, keys)
				if err != nil {
					return p, err
				}
				delete(maskCache, maskSlots[nextSlot])
				maskSlots[nextSlot] = b.id
				nextSlot = (nextSlot + 1) % len(maskSlots)
				maskCache[b.id] = mask
			}
			if mask[i/64]&(uint64(1)<<(i%64)) == 0 {
				continue
			}
		}
		if p.limitReached(size) {
			return p, nil
		}
		entry := cache[b.id]
		if entry == nil {
			if lru.Len() == 8 {
				delete(cache, lru.Remove(lru.Back()).(timelineBlock).b.id)
			}
			d, err := loadCols(ctx, tx, b, nil)
			if err != nil {
				return p, err
			}
			marks, err := blockMarks(ctx, tx, b, "")
			if err != nil {
				return p, err
			}
			entry = lru.PushFront(timelineBlock{b: b, data: d, marks: marks})
			cache[b.id] = entry
		} else {
			lru.MoveToFront(entry)
		}
		c := entry.Value.(timelineBlock)
		p.appendRow(b, c.data, i, c.marks[id], sec == undatedSecond, &size)
	}
	return p, rows.Err()
}

func timelineMask(ctx context.Context, tx *sql.Tx, b block, f Filter, needle string, keys []string) ([]uint64, error) {
	var rule []byte
	if f.Rule != "" {
		if err := tx.QueryRowContext(ctx, "SELECT mask FROM matches WHERE rule=? AND block=?", f.Rule, b.id).Scan(&rule); err != nil {
			return nil, err
		}
	}
	var d batch
	if len(keys) != 0 {
		var err error
		d, err = loadCols(ctx, tx, b, keys)
		if err != nil {
			return nil, err
		}
	}
	selected := make([]uint64, (b.n+63)/64)
	for i := range b.n {
		if (f.Rule == "" || i < len(rule) && rule[i] != 0) && matchesFields(d, i, f.Equals, needle) {
			selected[i/64] |= uint64(1) << (i % 64)
		}
	}
	return selected, nil
}
