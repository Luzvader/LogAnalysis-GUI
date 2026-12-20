package cases

import (
	"context"
	"database/sql"
	"errors"
)

// IndexVersion identifies the append-only set of sources in one committed read.
type IndexVersion struct {
	Sources, LastBlock, Events int64
}

func ReadIndexVersion(ctx context.Context, db *sql.DB) (v IndexVersion, err error) {
	err = db.QueryRowContext(ctx, `SELECT count(*), coalesce((SELECT max(id) FROM blocks),0), coalesce(sum(n),0) FROM sources`).
		Scan(&v.Sources, &v.LastBlock, &v.Events)
	return
}

// WalkPartitions reads only the selected fields, closing each read transaction
// before invoking visit so a slow consumer cannot hold the index's WAL open.
func WalkPartitions(ctx context.Context, db *sql.DB, v IndexVersion, fields []string, visit func(int, func(int, int) string) error) error {
	if len(fields) == 0 {
		return errors.New("faltan columnas de la partición")
	}
	keys := make([]string, len(fields))
	for i, k := range fields {
		keys[i] = "f" + k
	}
	var last, total int64
	for last < v.LastBlock {
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return err
		}
		var b block
		err = tx.QueryRowContext(ctx, "SELECT id,n FROM blocks WHERE id>? AND id<=? ORDER BY id LIMIT 1", last, v.LastBlock).Scan(&b.id, &b.n)
		var data batch
		if err == nil {
			if b.n <= 0 || b.n > maxRows {
				err = errors.New("partición del índice dañada")
			} else {
				data, err = loadCols(ctx, tx, b, keys)
			}
		}
		_ = tx.Rollback()
		if err != nil {
			return err
		}
		if err := visit(b.n, func(field, row int) string { return data.get(keys[field], row) }); err != nil {
			return err
		}
		last = b.id
		total += int64(b.n)
	}
	if total != v.Events {
		return errors.New("cobertura incompleta del índice")
	}
	return nil
}
