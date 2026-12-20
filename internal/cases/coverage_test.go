package cases

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestCountCoverage(t *testing.T) {
	store, id, db := testCase(t)
	src := addFile(t, filepath.Join(store.Root, id), db, "coverage.zip", archive(t, map[string]string{
		"selected.log": "timestamp=2026-02-13T04:05:06Z action=allow blocked=no srcip=192.0.2.1\ntimestamp=invalid action=\"\" blocked=yes\n",
		"outside.log":  "action=deny dstip=198.51.100.1 query=example.invalid\n",
	}), 3)
	f := Filter{Source: src.ID, Member: "selected.log"}
	fields := []string{"action|blocked", "query", "raw"}
	got, err := CountCoverage(t.Context(), db, f, fields)
	if err != nil || got.Total != 2 {
		t.Fatalf("coverage: %+v, %v", got, err)
	}
	for k, want := range map[string]FieldCoverage{
		"timestamp":      {NonEmpty: 1, Unusable: 1},
		"action":         {NonEmpty: 1, Empty: 1},
		"src_ip":         {NonEmpty: 1, Absent: 1},
		"dst_ip":         {Absent: 2},
		"query":          {Absent: 2},
		"action|blocked": {NonEmpty: 2},
		"raw":            {NonEmpty: 2},
	} {
		if got.Fields[k] != want {
			t.Errorf("%s: %+v, want %+v", k, got.Fields[k], want)
		}
	}
	f.Equals = map[string]string{"action": ""}
	got, err = CountCoverage(t.Context(), db, f, fields)
	if err != nil || got.Total != 1 || got.Fields["action"].Empty != 1 || got.Fields["action|blocked"].NonEmpty != 1 {
		t.Fatalf("explicit empty filter: %+v, %v", got, err)
	}
	f.Text = "not in selection"
	got, err = CountCoverage(t.Context(), db, f, fields)
	if err != nil || got.Total != 0 || got.Fields["action"] != (FieldCoverage{}) {
		t.Fatalf("zero rows: %+v, %v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := CountCoverage(ctx, db, f, fields); !errors.Is(err, context.Canceled) || got.Fields != nil {
		t.Fatalf("cancellation: %+v, %v", got, err)
	}
}
