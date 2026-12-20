package cases

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
)

type ViewChange struct {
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
		staleRule := ""
		if view.Filter.Rule != "" && (change.Filter == nil || change.Filter.Rule == "") {
			var stale bool
			if err := db.QueryRowContext(ctx, "SELECT "+ruleIsStale, view.Filter.Rule).Scan(&stale); err != nil {
				return View{}, err
			}
			if stale {
				staleRule, view.Filter.Rule = view.Filter.Rule, ""
			}
		}
		if view.Filter.Source != change.Source || view.Filter.Member != change.Member ||
			(change.Filter != nil && !sameFilter(view.Filter, *change.Filter)) ||
			!changeValue(&view.Columns, change.Columns) || !changeValue(&view.Charts, change.Charts) ||
			!changeValue(&view.Raw, change.Raw) {
			return View{}, conflict
		}
		for key, pair := range change.Equals {
			old, present := view.Filter.Equals[key]
			var value *string
			if present {
				value = &old
			}
			if !changeValue(&value, &pair) {
				return View{}, conflict
			}
			if value == nil {
				delete(view.Filter.Equals, key)
			} else {
				if view.Filter.Equals == nil {
					view.Filter.Equals = map[string]string{}
				}
				view.Filter.Equals[key] = *value
			}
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
