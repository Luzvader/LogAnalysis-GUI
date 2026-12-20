package cases

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Luzvader/LogAnalysis-GUI/internal/rules"
)

func testCase(t *testing.T) (Store, string, *sql.DB) {
	t.Helper()
	store := Store{Root: t.TempDir()}
	id, err := store.Create(t.Context(), "Caso de prueba", View{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return store, id, db
}

func addFile(t *testing.T, dir string, db *sql.DB, name, data string, count int64) Source {
	t.Helper()
	src, err := Add(t.Context(), dir, db, name, strings.NewReader(data), "")
	if err != nil {
		t.Fatal(err)
	}
	if src.Count != count || src.Size != int64(len(data)) || src.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(data))) {
		t.Fatalf("unexpected metadata: %+v", src)
	}
	return src
}

func archive(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	for name, text := range files {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(entry, text); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func matchCount(t *testing.T, db *sql.DB, rule Rule, want int64) {
	t.Helper()
	match, err := rules.Compile(rule.Kind, rule.Source)
	if err != nil {
		t.Fatal(err)
	}
	n, err := Run(t.Context(), db, rule, match)
	if err != nil || n != want {
		t.Fatalf("run %q = %d, %v, want %d", rule.Name, n, err, want)
	}
}

func TestMixedCaseRoundTrip(t *testing.T) {
	store, id, db := testCase(t)
	ctx := t.Context()
	dir := filepath.Join(store.Root, id)
	const first = "date=2026-01-02 time=12:14:00 devid=FGT100D srcip=192.0.2.7 dstport=443 action=deny"
	const logs = first + "\r\ndate=2026-01-02 time=12:15:00 devid=FGT100D srcip=192.0.2.8 action=allow\r\n"
	const jsonRow = `{"vendor":"SonicWall","action":"deny","src":"192.0.2.9","note":"café"}`
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := io.WriteString(gz, "timestamp,vendor,source,action\n2026-01-02T12:16:00Z,Check Point,192.0.2.10,deny\n"); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	forti := addFile(t, dir, db, "forti.log", logs, 2)
	check := addFile(t, dir, db, "check.csv.gz", compressed.String(), 1)
	zipped := archive(t, map[string]string{"inside/data.jsonl": jsonRow})
	sonic := addFile(t, dir, db, "fw.zip", zipped, 1)
	members, err := SourceMembers(ctx, db, sonic.ID)
	if err != nil || !slices.Equal(members, []Member{{Name: "inside/data.jsonl", Count: 1}}) {
		t.Fatalf("archive members = %+v, %v", members, err)
	}
	page, err := Search(ctx, db, Query{})
	if err != nil || len(page.Rows) != 4 || page.More {
		t.Fatalf("search = %+v, %v", page, err)
	}
	for i, want := range []struct {
		source, vendor string
		line           int64
	}{
		{forti.ID, "Fortinet", 1}, {forti.ID, "Fortinet", 2}, {check.ID, "Check Point", 2}, {sonic.ID, "SonicWall", 1},
	} {
		r := page.Rows[i]
		if r.ID != int64(i+1) || r.Source != want.source || r.Line != want.line || r.Fields["vendor"] != want.vendor {
			t.Fatalf("unexpected row %+v", r)
		}
	}
	if page.Rows[0].Raw != first || page.Rows[0].Fields["dst_port"] != "443" || page.Rows[3].Member != "inside/data.jsonl" || page.Rows[3].Raw != jsonRow {
		t.Fatalf("lost raw text, field or archive provenance: %+v", page.Rows)
	}
	s, err := Summarize(ctx, db, Query{After: 3, Charts: []string{"action", "vendor"}})
	var dated int64
	for _, n := range s.Bins {
		dated += n
	}
	if err != nil || s.Total != 4 || s.Undated != 1 || dated != 3 || s.Counts["action"]["deny"] != 3 || s.Counts["vendor"]["Fortinet"] != 2 {
		t.Fatalf("summary = %+v, %v", s, err)
	}
	when := time.Date(2026, 1, 2, 12, 14, 0, 0, time.UTC).Unix()
	for _, tc := range []struct {
		f    Filter
		want int64
	}{
		{Filter{From: when + 60, To: when + 120}, 2},
		{Filter{To: when}, 1},
		{Filter{Text: "CAFÉ"}, 1},
		{Filter{Text: "DeNy", Source: forti.ID, Equals: map[string]string{"src_ip": "192.0.2.7"}, From: when, To: when}, 1},
		{Filter{Text: "deny", Source: check.ID, Equals: map[string]string{"src_ip": "192.0.2.7"}}, 0},
		{Filter{Source: sonic.ID, Member: "inside/data.jsonl"}, 1},
		{Filter{Source: forti.ID, Member: "inside/data.jsonl"}, 0},
	} {
		q := Query{Filter: tc.f, Charts: []string{"src_ip"}}
		p, err := Search(ctx, db, q)
		if err != nil || int64(len(p.Rows)) != tc.want {
			t.Fatalf("search %+v: %+v, %v", tc.f, p, err)
		}
		s, err := Summarize(ctx, db, q)
		if err != nil || s.Total != tc.want {
			t.Fatalf("summary %+v: %+v, %v", tc.f, s, err)
		}
	}
	sigma := Rule{Name: "forti", Kind: "sigma", Source: `detection: {a: {vendor: Fortinet, action: deny}, condition: a}`, Author: "Lab"}
	yara := Rule{Name: "bloqueos", Kind: "yara", Source: `rule Ejemplo { strings: $d = "DENY" nocase condition: $d }`}
	matchCount(t, db, sigma, 1)
	matchCount(t, db, yara, 3)
	n, err := Run(ctx, db, Rule{Name: "raw", Kind: "YARA"}, func(raw string, fields map[string]string) (bool, error) {
		if raw == "" || fields != nil {
			t.Error("YARA requires only the raw event")
		}
		return true, nil
	})
	if err != nil || n != 4 {
		t.Fatal(n, err)
	}
	stop := errors.New("stop")
	if _, err := Run(ctx, db, yara, func(string, map[string]string) (bool, error) { return false, stop }); !errors.Is(err, stop) {
		t.Fatalf("run failure = %v", err)
	}
	filtered := Query{Filter: Filter{Rule: yara.Name}}
	p, err := Search(ctx, db, filtered)
	if err != nil || len(p.Rows) != 3 || p.Rows[1].ID != 3 {
		t.Fatalf("rule rollback: %+v, %v", p, err)
	}
	view := View{Notes: "Prueba", Raw: true, Columns: []string{"src_ip", "action"}, Charts: []string{"action"}, Rules: []Rule{sigma, yara}, Filter: Filter{Source: sonic.ID, Member: "inside/data.jsonl", Rule: yara.Name, Text: "deny"}}
	view.ActiveTab = "interior"
	view.Tabs = []AnalysisTab{
		{ID: "principal", Name: "Principal", Screen: "board", Columns: []string{"vendor"}, Charts: []string{}, Filter: Filter{Source: forti.ID, Rule: sigma.Name}},
		{ID: "interior", Name: "Archivo interior", Screen: "search", Columns: view.Columns, Charts: view.Charts, Filter: view.Filter, Raw: view.Raw},
		{ID: "ausente", Name: "Fuente ausente", Screen: "search", Filter: Filter{Source: NewID(), Member: "missing.csv"}},
	}
	if err := Save(ctx, db, view); err != nil {
		t.Fatal(err)
	}
	c, err := Info(ctx, db, id)
	if err != nil || c.Total != 4 || !slices.Contains(c.Fields, "note") || !reflect.DeepEqual(c.View, view) {
		t.Fatalf("saved case = %+v, %v", c, err)
	}
	var buf bytes.Buffer
	if err := store.Export(ctx, &buf, c); err != nil {
		t.Fatal(err)
	}
	copyID, err := store.Import(ctx, &buf)
	if err != nil || id == copyID {
		t.Fatalf("import = %q, %v", copyID, err)
	}
	other, err := store.Open(copyID)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	got, err := Info(ctx, other, copyID)
	if err != nil || got.Total != c.Total || got.Name != c.Name || !slices.Equal(got.Fields, c.Fields) || len(got.Sources) != 3 {
		t.Fatalf("imported case = %+v, %v", got, err)
	}
	for i, src := range got.Sources {
		old := c.Sources[i]
		if old.ID == src.ID || src.SHA256 != old.SHA256 || src.Name != old.Name || src.Size != old.Size || src.Count != old.Count {
			t.Fatalf("imported source %+v vs %+v", src, old)
		}
	}
	view.Filter.Source = got.Sources[2].ID
	view.Filter.Rule = ""
	view.Tabs[0].Filter = Filter{Source: got.Sources[0].ID}
	view.Tabs[1].Filter = view.Filter
	view.Tabs[2].Filter = Filter{}
	if !reflect.DeepEqual(got.View, view) {
		t.Fatalf("imported view = %+v, want %+v", got.View, view)
	}
	restored, err := Summarize(ctx, other, Query{Filter: got.View.Filter})
	if err != nil || restored.Total != 1 {
		t.Fatalf("restored archive filter: %+v, %v", restored, err)
	}
	p, err = Search(ctx, other, filtered)
	if err != nil || len(p.Rows) != 0 {
		t.Fatalf("import unexpectedly executed rules: %+v, %v", p, err)
	}
	matchCount(t, other, yara, 3)
	list, err := store.List(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("case list: %+v, %v", list, err)
	}
}

func TestRuleFieldPresence(t *testing.T) {
	store, id, db := testCase(t)
	addFile(t, filepath.Join(store.Root, id), db, "fields.csv", "src,dst,action,comment\n192.0.2.1,192.0.2.2,deny,\n192.0.2.3,192.0.2.4,allow\n", 2)
	matchCount(t, db, Rule{Name: "vacío", Kind: "sigma", Source: `detection: {a: {comment: ''}, condition: a}`}, 1)
	matchCount(t, db, Rule{Name: "ausente", Kind: "sigma", Source: `detection: {a: {comment|exists: false}, condition: a}`}, 1)
}

func TestWorkbookSource(t *testing.T) {
	store, id, db := testCase(t)
	xlsx := archive(t, map[string]string{
		"xl/workbook.xml":            `<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Eventos" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>`,
		"xl/sharedStrings.xml":       `<sst><si><t>source</t></si><si><t>action</t></si></sst>`,
		"xl/worksheets/sheet1.xml": `<worksheet><sheetData>
		<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>
		<row r="3"><c r="A3" t="inlineStr"><is><t>192.0.2.7</t></is></c><c r="B3" t="str"><v>deny</v></c></row>
		</sheetData></worksheet>`,
	})
	src := addFile(t, filepath.Join(store.Root, id), db, "firewall.xlsx", xlsx, 1)
	members, err := SourceMembers(t.Context(), db, src.ID)
	if err != nil || !slices.Equal(members, []Member{{Name: "Eventos", Count: 1}}) {
		t.Fatalf("workbook sheets = %+v, %v", members, err)
	}
	p, err := Search(t.Context(), db, Query{Filter: Filter{Source: src.ID, Member: "Eventos", Equals: map[string]string{"src_ip": "192.0.2.7"}}})
	if err != nil || len(p.Rows) != 1 || p.Rows[0].Member != "Eventos" || p.Rows[0].Line != 3 || p.Rows[0].Raw != "192.0.2.7,deny" {
		t.Fatalf("unexpected workbook page %+v, %v", p, err)
	}
	coverage, err := CountCoverage(t.Context(), db, Filter{Source: src.ID, Member: "Eventos"}, nil)
	if err != nil || coverage.Total != 1 || coverage.Fields["src_ip"].NonEmpty != 1 || coverage.Fields["timestamp"].Absent != 1 {
		t.Fatalf("workbook coverage: %+v, %v", coverage, err)
	}
}

func TestSimultaneousSources(t *testing.T) {
	store, id, db := testCase(t)
	ctx := t.Context()
	dir := filepath.Join(store.Root, id)
	errs := make(chan error, 2)
	for _, action := range []string{"deny", "allow"} {
		go func() {
			_, err := Add(ctx, dir, db, action+".log", strings.NewReader(strings.Repeat("action="+action+"\n", 24)), "")
			errs <- err
		}()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	page, err := Search(ctx, db, Query{})
	if err != nil || len(page.Rows) != 48 || page.Rows[0].Source == page.Rows[24].Source {
		t.Fatalf("concurrent import = %d rows, %v", len(page.Rows), err)
	}
	for i, r := range page.Rows {
		if r.ID != int64(i+1) || r.Line != int64(i%24+1) {
			t.Fatalf("overlapping row %d: %+v", i, r)
		}
	}
}

func TestPaginationAcrossBlocks(t *testing.T) {
	store, id, db := testCase(t)
	const n = maxRows + 7
	addFile(t, filepath.Join(store.Root, id), db, "pages.log", strings.Repeat("action=deny\n", n), n)
	var after int64
	for after < n {
		p, err := Search(t.Context(), db, Query{After: after, Filter: Filter{Equals: map[string]string{"action": "deny"}}})
		if err != nil || len(p.Rows) != min(100, n-int(after)) {
			t.Fatalf("after %d: %d rows, %v", after, len(p.Rows), err)
		}
		for _, row := range p.Rows {
			after++
			if row.ID != after || row.Line != after {
				t.Fatalf("after %d: %+v", after-1, row)
			}
		}
		if p.More != (after < n) {
			t.Fatalf("after %d: more = %v", after, p.More)
		}
	}
}

func TestIntegrityAndRollback(t *testing.T) {
	store, id, db := testCase(t)
	ctx := t.Context()
	dir := filepath.Join(store.Root, id)
	const original = "action=deny\n"
	src := addFile(t, dir, db, "event.log", original, 1)
	if _, err := Add(ctx, dir, db, "bad.log", strings.NewReader(original), strings.Repeat("0", 64)); err == nil {
		t.Fatal("incorrect hash accepted")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Add(canceled, dir, db, "cancel.log", strings.NewReader(original), ""); err == nil {
		t.Fatal("canceled import succeeded")
	}
	bad := strings.Repeat(original, maxRows) + "\x00binary"
	if _, err := Add(ctx, dir, db, "partial.log", strings.NewReader(bad), ""); err == nil {
		t.Fatal("invalid last line accepted")
	}
	c, err := Info(ctx, db, id)
	if err != nil || c.Total != 1 || len(c.Sources) != 1 {
		t.Fatalf("info after failure: %+v, %v", c, err)
	}
	s, err := Summarize(ctx, db, Query{})
	if err != nil || s.Total != 1 {
		t.Fatalf("index after failure: %+v, %v", s, err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.bin"))
	if err != nil || len(files) != 1 {
		t.Fatalf("originals after failure: %v, %v", files, err)
	}
	m, err := json.Marshal(manifest{Version: 1, Case: c})
	if err != nil {
		t.Fatal(err)
	}
	const changed = "action=drop\n"
	badArchive := archive(t, map[string]string{"manifest.json": string(m), "sources/" + src.ID: changed})
	if _, err := store.Import(ctx, strings.NewReader(badArchive)); err == nil {
		t.Fatal("changed original accepted during import")
	}
	if entries, err := os.ReadDir(store.Root); err != nil || len(entries) != 1 {
		t.Fatalf("import left partial case: %v, %v", entries, err)
	}
	if err := os.WriteFile(files[0], []byte(changed), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.Export(ctx, io.Discard, c); err == nil {
		t.Fatal("changed original accepted during export")
	}
}

func TestStaleRules(t *testing.T) {
	store, id, db := testCase(t)
	dir := filepath.Join(store.Root, id)
	ctx := t.Context()
	addFile(t, dir, db, "first", "action=deny", 1)
	rule := Rule{Name: "bloqueo", Kind: "sigma", Source: "detection: {a: {action: deny}, condition: a}"}
	matchCount(t, db, rule, 1)
	f := Filter{Rule: rule.Name}
	if err := Save(ctx, db, View{Filter: f}); err != nil {
		t.Fatal(err)
	}
	addFile(t, dir, db, "second", "action=deny", 1)
	c, err := Info(ctx, db, id)
	if err != nil || !c.StaleRule || c.View.Filter.Rule != "" {
		t.Fatal(c, err)
	}
	if _, err = Search(ctx, db, Query{Filter: f}); err == nil {
		t.Fatal("incomplete rule results")
	}
	change := ViewChange{Filter: &c.View.Filter, Raw: &valueChange[bool]{After: true}}
	saved, err := SaveViewChange(ctx, db, change)
	if err != nil || !saved.Raw || saved.Filter.Rule != "" {
		t.Fatal(saved, err)
	}
	matchCount(t, db, rule, 2)
}

func TestViewChangePreservesOtherFields(t *testing.T) {
	_, _, db := testCase(t)
	ctx := t.Context()
	before := View{Notes: "nota posterior a la revisión", Charts: []string{"action"}}
	if err := Save(ctx, db, before); err != nil {
		t.Fatal(err)
	}
	change := ViewChange{
		Filter:  &Filter{Text: "selección local sin guardar", Equals: map[string]string{}},
		Columns: &valueChange[[]string]{After: []string{"vendor"}},
	}
	if _, err := SaveViewChange(ctx, db, change); err == nil {
		t.Fatal("unsaved selection accepted")
	}
	change.Filter.Text = ""
	saved, err := SaveViewChange(ctx, db, change)
	if err != nil || saved.Notes != before.Notes || !slices.Equal(saved.Charts, before.Charts) ||
		!slices.Equal(saved.Columns, change.Columns.After) {
		t.Fatal(saved, err)
	}
	if _, err := SaveViewChange(ctx, db, change); err == nil {
		t.Fatal("stale columns accepted")
	}
}

func TestViewChangeTargetsOnlyItsAnalysisTab(t *testing.T) {
	_, _, db := testCase(t)
	ctx := t.Context()
	const other = "69f681b1-c811-4942-823d-0ca9f0e90599"
	before := View{
		Notes:     "nota del caso",
		ActiveTab: other,
		Tabs: []AnalysisTab{
			{ID: "principal", Name: "Principal", Screen: "search", Columns: []string{"action"}},
			{ID: other, Name: "Otra", Screen: "board", Columns: []string{"action"}},
		},
	}
	if err := Save(ctx, db, before); err != nil {
		t.Fatal(err)
	}
	change := ViewChange{Columns: &valueChange[[]string]{Before: []string{"action"}, After: []string{"vendor"}}}
	if _, err := SaveViewChange(ctx, db, change); err == nil {
		t.Fatal("cambio sin pestaña aceptado")
	}
	change.TabID = "principal"
	saved, err := SaveViewChange(ctx, db, change)
	if err != nil || saved.ActiveTab != other || saved.Notes != before.Notes ||
		!slices.Equal(saved.Columns, before.Tabs[1].Columns) ||
		!slices.Equal(saved.Tabs[0].Columns, change.Columns.After) ||
		!slices.Equal(saved.Tabs[1].Columns, before.Tabs[1].Columns) {
		t.Fatalf("cambio de pestaña = %+v, %v", saved, err)
	}
}

func TestLabClocks(t *testing.T) {
	want := time.Date(2026, 1, 2, 12, 34, 56, 0, time.UTC).Unix()
	for _, s := range []string{"Jan  2 2026 12:34:56:", "Jan 02 2026 12:34:56", "2026-01-02T13:34:56+0100", "2026-01-02 12:34:56 UTC", "2026-01-02T12:34:56.023Z"} {
		if got, ok := eventTime(s); !ok || got.Unix() != want {
			t.Errorf("%q => %v, want %d", s, got, want)
		}
	}
	if _, ok := eventTime("Jan  2 12:34:56"); ok {
		t.Fatal("year inferred")
	}
}
