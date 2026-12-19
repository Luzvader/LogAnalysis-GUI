package cases

import (
	"archive/zip"
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestEventMarks(t *testing.T) {
	s, id, db := testCase(t)
	dir := filepath.Join(s.Root, id)
	ctx := t.Context()
	addFile(t, dir, db, "test.csv", "action,src_ip\ndeny,192.0.2.1\nallow,192.0.2.2\n", 2)
	// Simulate reopening an index made before bookmarks existed.
	if _, e := db.Exec("DROP TABLE IF EXISTS marks"); e != nil {
		t.Fatal(e)
	}
	old, e := s.Open(id)
	if e != nil {
		t.Fatal(e)
	}
	defer old.Close()
	for _, m := range []Mark{{ID: 3, Category: "Confirmado"}, {ID: 0}, {ID: 1, Category: strings.Repeat("X", 100)}, {ID: 1, Note: "missing class"}} {
		if _, e := SetMark(ctx, old, m); e == nil {
			t.Fatal("invalid mark accepted", m)
		}
	}
	for _, m := range []Mark{{ID: 1, Category: "Revisar"}, {ID: 2, Category: "Descartado"}, {ID: 1, Category: "Confirmado", Note: "Ticket <123>"}} {
		if _, e := SetMark(ctx, old, m); e != nil {
			t.Fatal(e)
		}
	}
	addFile(t, dir, db, "new.log", "action=deny", 1)
	c, e := Info(ctx, db, id)
	if e != nil || c.MarkCount != 2 || c.Categories["Confirmado"] != 1 {
		t.Fatal(c, e)
	}
	q := Query{Filter: Filter{Marked: true, Equals: map[string]string{"action": "deny"}}}
	p, e := Search(ctx, db, q)
	if e != nil || len(p.Rows) != 1 || p.Rows[0].Mark == nil || p.Rows[0].Mark.Note != "Ticket <123>" {
		t.Fatal(p, e)
	}
	summary, e := Summarize(ctx, db, Query{Filter: Filter{Category: "Descartado"}, Charts: []string{"action"}})
	if e != nil || summary.Total != 1 || summary.Counts["action"]["allow"] != 1 {
		t.Fatal(summary, e)
	}
	var data bytes.Buffer
	if e = s.Export(ctx, &data, c); e != nil {
		t.Fatal(e)
	}
	otherID, e := s.Import(ctx, bytes.NewReader(data.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	other, e := s.Open(otherID)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	p, e = Search(ctx, other, q)
	if e != nil || len(p.Rows) != 1 || p.Rows[0].Mark == nil || p.Rows[0].Mark.Note != "Ticket <123>" || p.Rows[0].Source == c.Sources[0].ID {
		t.Fatal(p, e)
	}
	if _, e = SetMark(ctx, other, Mark{ID: 1}); e != nil {
		t.Fatal(e)
	}
	p, e = Search(ctx, other, q)
	if e != nil || len(p.Rows) != 0 {
		t.Fatal(p, e)
	}
	orig, e := Info(ctx, db, id)
	if e != nil || orig.MarkCount != 2 {
		t.Fatal(e, orig)
	}
	z, e := zip.NewReader(bytes.NewReader(data.Bytes()), int64(data.Len()))
	if e != nil {
		t.Fatal(e)
	}
	entries := map[string]string{}
	for _, f := range z.File {
		r, e := f.Open()
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(r)
		r.Close()
		if e != nil {
			t.Fatal(e)
		}
		entries[f.Name] = string(b)
	}
	entries["marks.jsonl"] = strings.Replace(entries["marks.jsonl"], `"ID":1`, `"ID":3`, 1)
	if _, e = s.Import(ctx, strings.NewReader(archive(t, entries))); e == nil {
		t.Fatal("misassigned mark accepted")
	}
	list, e := s.List(ctx)
	if e != nil || len(list) != 2 {
		t.Fatal("partial case", list, e)
	}
}
