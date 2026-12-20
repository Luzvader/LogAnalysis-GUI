package cases

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
)

type ViewChange struct {
	TabID           string
	Source, Member  string
	Filter          *Filter
	Columns, Charts *valueChange[[]string]
	Raw             *valueChange[bool]
	Equals          map[string]valueChange[*string]
}

type valueChange[T any] struct{ Before, After T }

func changeValue[T any](value *T, change *valueChange[T]) bool {
	if change == nil {
		return true
	}
	if !reflect.DeepEqual(*value, change.Before) {
		return false
	}
	*value = change.After
	return true
}

func sameFilter(left, right Filter) bool {
	if len(left.Equals) == 0 && len(right.Equals) == 0 {
		left.Equals, right.Equals = nil, nil
	}
	return reflect.DeepEqual(left, right)
}

func SaveViewChange(ctx context.Context, db *sql.DB, change ViewChange) (View, error) {
	conflict := errors.New("la vista guardada ha cambiado, vuelve a abrir el caso antes de revisar la propuesta")
	if len(change.Equals) > 3 {
		return View{}, errors.New("demasiados filtros en el cambio de vista")
	}
	for range 3 {
		var before []byte
		var view View
		if err := db.QueryRowContext(ctx, "SELECT view FROM info").Scan(&before); err != nil {
			return View{}, err
		}
		if err := json.Unmarshal(before, &view); err != nil {
			return View{}, err
		}
		filter, columns, charts, raw := &view.Filter, &view.Columns, &view.Charts, &view.Raw
		if len(view.Tabs) > 0 {
			found := false
			for i := range view.Tabs {
				tab := &view.Tabs[i]
				if tab.ID == change.TabID {
					filter, columns, charts, raw = &tab.Filter, &tab.Columns, &tab.Charts, &tab.Raw
					found = true
					break
				}
			}
			if !found {
				return View{}, conflict
			}
		} else if change.TabID != "" && change.TabID != "principal" {
			return View{}, conflict
		}
		staleRule := ""
		if filter.Rule != "" && (change.Filter == nil || change.Filter.Rule == "") {
			var stale bool
			if err := db.QueryRowContext(ctx, "SELECT "+ruleIsStale, filter.Rule).Scan(&stale); err != nil {
				return View{}, err
			}
			if stale {
				staleRule, filter.Rule = filter.Rule, ""
			}
		}
		if filter.Source != change.Source || filter.Member != change.Member ||
			(change.Filter != nil && !sameFilter(*filter, *change.Filter)) ||
			!changeValue(columns, change.Columns) || !changeValue(charts, change.Charts) ||
			!changeValue(raw, change.Raw) {
			return View{}, conflict
		}
		for key, pair := range change.Equals {
			old, present := filter.Equals[key]
			var value *string
			if present {
				value = &old
			}
			if !changeValue(&value, &pair) {
				return View{}, conflict
			}
			if value == nil {
				delete(filter.Equals, key)
			} else {
				if filter.Equals == nil {
					filter.Equals = map[string]string{}
				}
				filter.Equals[key] = *value
			}
		}
		if view.ActiveTab == change.TabID {
			view.Filter, view.Columns, view.Charts, view.Raw = *filter, *columns, *charts, *raw
		}
		after, err := encodeView(view)
		if err != nil {
			return View{}, err
		}
		// Retry an unrelated concurrent write without replacing its fields.
		query := "UPDATE info SET view=? WHERE view=?"
		args := []any{after, before}
		if staleRule != "" {
			query += " AND " + ruleIsStale
			args = append(args, staleRule)
		}
		result, err := db.ExecContext(ctx, query, args...)
		if err != nil {
			return View{}, err
		}
		if changed, err := result.RowsAffected(); err != nil || changed == 1 {
			return view, err
		}
	}
	return View{}, conflict
}

const ruleIsStale = "NOT EXISTS(SELECT 1 FROM runs WHERE rule=? AND upto=(SELECT COALESCE(SUM(n), 0) FROM sources))"
