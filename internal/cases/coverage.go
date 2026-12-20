package cases

import (
	"context"
	"database/sql"
	"strings"
)

type FieldCoverage struct {
	NonEmpty, Empty, Absent, Unusable int64
}

type Coverage struct {
	Total  int64
	Fields map[string]FieldCoverage
}

func CountCoverage(ctx context.Context, db *sql.DB, filter Filter, groups []string) (Coverage, error) {
	result := Coverage{Fields: make(map[string]FieldCoverage)}
	columns := map[string][]string{
		"timestamp": {"ts", "ftimestamp"},
		"action":    {"faction"},
		"src_ip":    {"fsrc_ip"},
		"dst_ip":    {"fdst_ip"},
	}
	for _, group := range groups {
		if group == "raw" {
			continue
		}
		if _, ok := columns[group]; !ok {
			for key := range strings.SplitSeq(group, "|") {
				columns[group] = append(columns[group], "f"+key)
			}
		}
	}
	keySet := map[string]bool{}
	var keys []string
	for group, cols := range columns {
		result.Fields[group] = FieldCoverage{}
		for _, k := range cols {
			if !keySet[k] {
				keys = append(keys, k)
				keySet[k] = true
			}
		}
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Coverage{}, err
	}
	defer tx.Rollback()
	err = walk(ctx, tx, Query{Filter: filter}, keys, func(_ block, d batch, sel []int) error {
		result.Total += int64(len(sel))
		for group, cols := range columns {
			if err := ctx.Err(); err != nil {
				return err
			}
			n := result.Fields[group]
			for _, i := range sel {
				empty := false
				present := false
				for _, k := range cols {
					col := d[k]
					if i >= len(col) || col[i] == absent {
						continue
					}
					if col[i] == "" {
						empty = true
						continue
					}
					if group == "timestamp" && k == "ftimestamp" {
						n.Unusable++
					} else {
						n.NonEmpty++
					}
					present = true
					break
				}
				if !present {
					if empty {
						n.Empty++
					} else {
						n.Absent++
					}
				}
			}
			result.Fields[group] = n
		}
		return nil
	})
	if err != nil {
		return Coverage{}, err
	}
	for _, group := range groups {
		if group == "raw" {
			// The indexer stores the original text for every event.
			result.Fields[group] = FieldCoverage{NonEmpty: result.Total}
			break
		}
	}
	return result, nil
}
