package cases

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/s2"
)

func timelinePages(t *testing.T, db *sql.DB, q Query) []Row {
	t.Helper()
	var rows []Row
	for {
		page, err := Search(t.Context(), db, q)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, page.Rows...)
		if !page.More {
			return rows
		}
		if len(page.Rows) != 100 || q.After == page.Rows[len(page.Rows)-1].ID {
			t.Fatalf("página no avanza: %d filas desde %d", len(page.Rows), q.After)
		}
		q.After = page.Rows[len(page.Rows)-1].ID
	}
}

func oracleTime(t *testing.T, r Row) (time.Time, bool) {
	t.Helper()
	parts := strings.Split(r.Fields["message"], "-")
	if len(parts) != 3 || parts[0] != "synthetic" {
		t.Fatalf("registro inesperado: %+v", r)
	}
	member, err := strconv.Atoi(parts[1])
	line, lineErr := strconv.Atoi(parts[2])
	names := []string{"z-last/z.csv", "base/first.csv", "mid/overlap.csv"}
	if err != nil || lineErr != nil || member < 0 || member >= len(names) || line < 0 || line >= 71 ||
		r.Member != names[member] || r.Line != int64(line+2) || !strings.HasSuffix(r.Raw, r.Fields["message"]) {
		t.Fatalf("procedencia incorrecta: %+v", r)
	}
	if line == 7 || line == 45 || line == 70 {
		return time.Time{}, false
	}
	base := time.Date(2025, 6, 20, 0, 0, 0, 0, time.UTC)
	if line < 2 {
		return base.Add(10*time.Second + time.Duration(100000001-line)), true
	}
	progress := (line*31 + member*2) % 70
	ns := []time.Duration{1, 150000001, 150000000, 900000000}[(line+member)%4]
	return base.Add(time.Duration(progress%4)*24*time.Hour + time.Duration(progress*13%45)*time.Minute + ns), true
}

func TestArchiveTimeline(t *testing.T) {
	for _, name := range []string{"overlap.zip", "overlap.7z", "overlap-rar4.rar", "overlap-rar5.rar"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			store, id, db := testCase(t)
			dir := filepath.Join(store.Root, id)
			data, err := os.ReadFile(filepath.Join("testdata", "archive", name))
			if err != nil {
				t.Fatal(err)
			}
			src := addFile(t, dir, db, "captura.dat", string(data), 213)
			info, err := Info(ctx, db, id)
			if err != nil || info.View.DefaultOrder != chronologicalOrder || info.View.Order != "" {
				t.Fatalf("orden predeterminado: %+v, %v", info.View, err)
			}
			// A new archive must leave the saved view compatible with conditional AI view edits.
			view, err := SaveViewChange(ctx, db, ViewChange{TabID: "principal", Raw: &valueChange[bool]{Before: false, After: true}})
			if err != nil || !view.Raw || view.DefaultOrder != chronologicalOrder {
				t.Fatalf("guardado condicional: %+v, %v", view, err)
			}
			members, err := SourceMembers(ctx, db, src.ID)
			if want := []Member{{"base/first.csv", 71}, {"mid/overlap.csv", 71}, {"z-last/z.csv", 71}}; err != nil || !slices.Equal(members, want) {
				t.Fatalf("miembros: %+v, %v", members, err)
			}
			if raw, err := os.ReadFile(filepath.Join(dir, src.ID+".bin")); err != nil || !bytes.Equal(raw, data) {
				t.Fatalf("original del contenedor: %v", err)
			}
			// The separate source precedes the archive in the global timeline.
			addFile(t, dir, db, "extra.log", "date=2025-06-20 time=01:00:00.000000001 tz=+0100 action=allow\n", 1)
			ingest := timelinePages(t, db, Query{})
			want := slices.Clone(ingest)
			times := make(map[int64]time.Time)
			seen := make(map[string]bool)
			for i, r := range ingest {
				if r.ID != int64(i+1) {
					t.Fatalf("ID fuera del orden de ingesta: %d", r.ID)
				}
				if r.ID == 214 {
					times[r.ID] = time.Date(2025, 6, 20, 0, 0, 0, 1, time.UTC)
					continue
				}
				clock, dated := oracleTime(t, r)
				if r.Undated == dated || seen[r.Fields["message"]] {
					t.Fatalf("duplicado o fecha incorrecta: %+v", r)
				}
				seen[r.Fields["message"]] = true
				if dated {
					times[r.ID] = clock
				}
			}
			slices.SortFunc(want, func(a, b Row) int {
				x, xDated := times[a.ID]
				y, yDated := times[b.ID]
				switch {
				case xDated && !yDated:
					return -1
				case !xDated && yDated:
					return 1
				}
				if byTime := x.Compare(y); byTime != 0 {
					return byTime
				}
				return int(a.ID - b.ID)
			})
			q := Query{Order: chronologicalOrder}
			got := timelinePages(t, db, q)
			if !reflect.DeepEqual(got, want) {
				for i := range min(len(got), len(want)) {
					if !reflect.DeepEqual(got[i], want[i]) {
						t.Fatalf("posición %d: %+v; esperada %+v", i, got[i], want[i])
					}
				}
				t.Fatalf("cantidad %d; esperada %d", len(got), len(want))
			}
			q.After = want[99].ID
			page2, err := Search(ctx, db, q)
			q.After = 0
			firstAgain, prevErr := Search(ctx, db, q)
			if err != nil || prevErr != nil || !reflect.DeepEqual(page2.Rows, want[100:200]) || !reflect.DeepEqual(firstAgain.Rows, want[:100]) {
				t.Fatalf("cursor siguiente/anterior: %v / %v", err, prevErr)
			}
			f := Filter{Source: src.ID, Member: members[1].Name, Text: "SYNTHETIC", Equals: map[string]string{"action": "deny"}}
			q.Filter = f
			var filtered []Row
			for _, r := range want {
				if r.Member == f.Member && r.Fields["action"] == "deny" {
					filtered = append(filtered, r)
				}
			}
			if got := timelinePages(t, db, q); len(filtered) == 0 || !reflect.DeepEqual(got, filtered) {
				t.Fatalf("filtros combinados: %d; esperados %d", len(got), len(filtered))
			}

			selected := filtered[0]
			mark := Mark{ID: selected.ID, Category: "Confirmado", Note: "fixture sintético"}
			if _, err := SetMark(ctx, db, mark); err != nil {
				t.Fatal(err)
			}
			rule := Rule{Name: "sintética"}
			if count, err := Run(ctx, db, rule, func(raw string, fields map[string]string) (bool, error) {
				return fields["action"] == "deny", nil
			}); err != nil || count == 0 {
				t.Fatalf("regla: %d, %v", count, err)
			}
			q.Filter = Filter{Category: mark.Category, Rule: rule.Name, From: times[selected.ID].Unix(), To: times[selected.ID].Unix()}
			if got := timelinePages(t, db, q); len(got) != 1 || got[0].ID != selected.ID || got[0].Mark == nil || *got[0].Mark != mark {
				t.Fatalf("fecha, regla y marca: %+v", got)
			}
			view.Tabs = []AnalysisTab{
				{ID: "principal", Name: "Principal", Screen: "search", Columns: []string{"message", "timestamp"}, Filter: f, Raw: true, Order: chronologicalOrder},
				{ID: "segunda", Name: "Segunda", Screen: "board", Order: "ingest"},
			}
			view.ActiveTab = "principal"
			if err := Save(ctx, db, view); err != nil {
				t.Fatal(err)
			}
			c, err := Info(ctx, db, id)
			if err != nil {
				t.Fatal(err)
			}
			var backup bytes.Buffer
			if err := store.Export(ctx, &backup, c); err != nil {
				t.Fatal(err)
			}
			copyID, err := store.Import(ctx, &backup)
			if err != nil {
				t.Fatal(err)
			}
			copyDB, err := store.Open(copyID)
			if err != nil {
				t.Fatal(err)
			}
			defer copyDB.Close()
			restored, err := Info(ctx, copyDB, copyID)
			if err != nil || restored.Total != 214 || restored.MarkCount != 1 || len(restored.Sources) != 2 || len(restored.View.Tabs) != 2 {
				t.Fatalf("caso restaurado: %+v, %v", restored, err)
			}
			newSrc := restored.Sources[0]
			if newSrc.SHA256 != src.SHA256 || restored.View.Order != chronologicalOrder || restored.View.DefaultOrder != chronologicalOrder ||
				restored.View.Tabs[1].Order != "ingest" || !restored.View.Raw || !slices.Equal(restored.View.Columns, view.Tabs[0].Columns) ||
				restored.View.Filter.Source != newSrc.ID || restored.View.Filter.Member != f.Member {
				t.Fatalf("procedencia o vista perdida: %+v", restored)
			}
			q.Filter = restored.View.Filter
			q.After = 0
			got = timelinePages(t, copyDB, q)
			selected.Source, selected.Mark = newSrc.ID, &mark
			if len(got) != len(filtered) || !reflect.DeepEqual(got[0], selected) {
				t.Fatalf("evento distinto tras restauración")
			}
		})
	}
}

func TestArchiveRollback(t *testing.T) {
	for _, name := range []string{"overlap.zip", "overlap.7z", "overlap-rar4.rar", "overlap-rar5.rar"} {
		t.Run(name, func(t *testing.T) {
			store, id, db := testCase(t)
			dir := filepath.Join(store.Root, id)
			data, err := os.ReadFile(filepath.Join("testdata", "archive", name))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Add(t.Context(), dir, db, name, bytes.NewReader(data[:len(data)-100]), ""); err == nil {
				t.Fatal("archivo truncado aceptado")
			}
			info, err := Info(t.Context(), db, id)
			originals, globErr := filepath.Glob(filepath.Join(dir, "*.bin"))
			if err != nil || globErr != nil || info.Total != 0 || len(info.Sources) != 0 || len(originals) != 0 || info.View.DefaultOrder != "" {
				t.Fatalf("publicación parcial: %+v, %v, %v, %v", info, originals, err, globErr)
			}
			if got := timelinePages(t, db, Query{Order: chronologicalOrder}); len(got) != 0 {
				t.Fatalf("índice parcial de %d eventos", len(got))
			}
		})
	}
}

func TestTimelineLegacy(t *testing.T) {
	ctx := t.Context()
	store, id, db := testCase(t)
	dir := filepath.Join(store.Root, id)
	addFile(t, dir, db, "legacy.log",
		"date=2025-06-20 time=12:01:00.123456789 tz=-0400 action=deny\n"+
			"date=2025-06-20 time=12:02:00.123456789 tz=+0530 action=deny\nmessage=sin-fecha\n", 3)
	// Reproduce the columns written by the preceding version, which ignored separate zones on fractional clocks.
	var oldClock, oldSeconds column
	for i, minute := range []int{1, 2} {
		stamp := time.Date(2025, 6, 20, 12, minute, 0, 123456789, time.UTC)
		oldClock.add(i, stamp.Format("2006-01-02 15:04:05.999999999"))
		oldSeconds.add(i, strconv.FormatInt(stamp.Unix(), 10))
	}
	if _, err := db.ExecContext(ctx, "DROP TABLE timeline; DROP TABLE timeline_complete"); err != nil {
		t.Fatal(err)
	}
	for k, c := range map[string]column{"ftimestamp": oldClock, "ts": oldSeconds} {
		if _, err := db.ExecContext(ctx, "UPDATE cols SET data=? WHERE block=1 AND k=?", s2.Encode(nil, c.buf), k); err != nil {
			t.Fatal(err)
		}
	}
	lo := time.Date(2025, 6, 20, 12, 1, 0, 0, time.UTC).Unix()
	if _, err := db.ExecContext(ctx, "UPDATE blocks SET lo=?,hi=? WHERE id=1", lo, lo+60); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(id)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	addFile(t, dir, db, "extra.log", "timestamp=1970-01-01T00:00:00.000000001Z action=allow\n", 1)
	if rows := timelinePages(t, db, Query{}); len(rows) != 4 || rows[0].ID != 1 {
		t.Fatalf("ingesta histórica: %v", rows)
	}
	for i := 0; i < 2; i++ {
		rows := timelinePages(t, db, Query{Order: chronologicalOrder})
		if len(rows) != 4 || rows[0].ID != 4 || rows[0].Undated || rows[1].ID != 2 || rows[2].ID != 1 || rows[3].ID != 3 || !rows[3].Undated {
			t.Fatalf("backfill %d: %+v", i, rows)
		}
	}
	instant := time.Date(2025, 6, 20, 6, 32, 0, 0, time.UTC).Unix()
	for _, order := range []string{"ingest", chronologicalOrder} {
		q := Query{Order: order, Filter: Filter{From: instant, To: instant}}
		if rows := timelinePages(t, db, q); len(rows) != 1 || rows[0].ID != 2 {
			t.Fatalf("intervalo histórico %s: %+v", order, rows)
		}
		s, err := Summarize(ctx, db, q)
		if err != nil || s.Total != 1 || s.Undated != 0 {
			t.Fatalf("actividad histórica %s: %+v, %v", order, s, err)
		}
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM timeline").Scan(&count); err != nil || count != 4 {
		t.Fatalf("filas cronológicas: %d, %v", count, err)
	}
	info, err := Info(ctx, db, id)
	if err != nil || info.View.DefaultOrder != "" {
		t.Fatalf("vista histórica: %+v, %v", info.View, err)
	}
	var backup bytes.Buffer
	if err := store.Export(ctx, &backup, info); err != nil {
		t.Fatal(err)
	}
	restored, err := store.Import(ctx, &backup)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := store.Open(restored)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	if c, err := Info(ctx, legacy, restored); err != nil || c.Total != 4 || c.View.Order != "" || c.View.DefaultOrder != "" {
		t.Fatalf("paquete histórico: %+v, %v", c, err)
	}
	if rows := timelinePages(t, legacy, Query{Order: chronologicalOrder}); len(rows) != 4 || rows[0].ID != 4 ||
		rows[1].ID != 2 || rows[2].ID != 1 || rows[3].ID != 3 {
		t.Fatalf("orden tras restaurar un caso antiguo: %+v", rows)
	}
}

func BenchmarkTimelineFilteredInterleave(b *testing.B) {
	for _, blocks := range []int{8, 9} {
		b.Run(fmt.Sprint(blocks), func(b *testing.B) {
			ctx := b.Context()
			store := Store{Root: b.TempDir()}
			id, err := store.Create(ctx, "Sintético", View{}, nil)
			if err != nil {
				b.Fatal(err)
			}
			db, err := store.Open(id)
			if err != nil {
				b.Fatal(err)
			}
			defer db.Close()
			dir := filepath.Join(store.Root, id)
			for block := range blocks {
				var data strings.Builder
				for i := range 300 {
					t := time.Unix(int64(1700000000+i), int64(block)).UTC().Format(time.RFC3339Nano)
					fmt.Fprintf(&data, "timestamp=%s message=sintetico-%d-%d\n", t, block, i)
				}
				if _, err := Add(ctx, dir, db, "extra.log", strings.NewReader(data.String()), ""); err != nil {
					b.Fatal(err)
				}
			}
			q := Query{Filter: Filter{Text: "sin coincidencias"}, Order: chronologicalOrder}
			b.ResetTimer()
			for range b.N {
				page, err := Search(ctx, db, q)
				if err != nil || len(page.Rows) != 0 {
					b.Fatalf("búsqueda: %d, %v", len(page.Rows), err)
				}
			}
		})
	}
}
