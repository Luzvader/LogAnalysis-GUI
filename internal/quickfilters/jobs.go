// Package quickfilters manages consented analysis independently of interactive chat.
package quickfilters

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/Luzvader/LogAnalysis-GUI/internal/assistant"
	"github.com/Luzvader/LogAnalysis-GUI/internal/cases"
)

type Settings struct {
	Endpoint, Model string
}

type provider struct {
	Settings
	key string
}

func configured() provider {
	p := provider{Settings{os.Getenv("LOGANALYSIS_AI_ENDPOINT"), os.Getenv("LOGANALYSIS_AI_MODEL")}, os.Getenv("LOGANALYSIS_AI_KEY")}
	if assistant.CheckEndpoint(p.Endpoint) != nil ||
		p.Model == "" || strings.TrimSpace(p.Model) != p.Model || len(p.Model) > 160 || strings.ContainsFunc(p.Model, unicode.IsControl) ||
		len(p.key) > 4096 || strings.ContainsFunc(p.key, unicode.IsControl) {
		return provider{}
	}
	u, err := url.Parse(p.Endpoint)
	if err != nil || strings.HasSuffix(u.Host, ":") {
		return provider{}
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return provider{}
		}
	}
	return p
}

func Enabled() bool { return configured().Endpoint != "" }

func (j *Jobs) Status(id string) (State, error) {
	if err := j.store.CheckCase(id); err != nil {
		return State{}, err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	p := configured()
	if e := j.current(id, p); e != nil {
		return e.state, nil
	}
	if p.Endpoint == "" {
		return State{}, nil
	}
	return State{Settings: p.Settings, Scope: j.scope(id, p)}, nil
}

type Suggestion struct {
	Filters map[string]string
	Count   int64
}

type State struct {
	Settings
	Scope, Phase, Error, Result                 string
	Consent                                     bool
	Version, Processed, Total, Sent, Partitions int64
	Suggestions                                 []Suggestion
}

type Action struct {
	Scope, Result string
	Consent       bool
	Version       int64
	Index         int
}

type job struct{ cancel context.CancelFunc }

type entry struct {
	state State
	job   *job
}

type Jobs struct {
	store   cases.Store
	secret  []byte
	mu      sync.Mutex
	entries map[string]*entry
	workers chan struct{}
}

func New(store cases.Store) *Jobs {
	return &Jobs{store: store, secret: []byte(rand.Text()), entries: make(map[string]*entry), workers: make(chan struct{}, 2)}
}

func (j *Jobs) scope(id string, p provider) string {
	m := hmac.New(sha256.New, j.secret)
	for _, s := range []string{id, p.Endpoint, p.Model, p.key} {
		m.Write([]byte(s + "\x00"))
	}
	return hex.EncodeToString(m.Sum(nil))
}

func (j *Jobs) stop(id string) {
	if old := j.entries[id]; old != nil && old.job != nil {
		old.job.cancel()
	}
	delete(j.entries, id)
}

func (j *Jobs) current(id string, p provider) *entry {
	e := j.entries[id]
	if e != nil && (p.Endpoint == "" || e.state.Scope != j.scope(id, p)) {
		j.stop(id)
		return nil
	}
	return e
}

func (j *Jobs) SourcesChanged(id string, db *sql.DB) {
	j.mu.Lock()
	defer j.mu.Unlock()
	p := configured()
	e := j.current(id, p)
	if e == nil {
		return
	}
	snapshot, err := cases.ReadIndexVersion(context.Background(), db)
	if err != nil {
		if e.job != nil {
			e.job.cancel()
			e.job = nil
		}
		e.state.Phase, e.state.Error, e.state.Suggestions = "failed", "No se pudo leer la versión del índice.", nil
		return
	}
	if snapshot.Sources > e.state.Version {
		j.start(id, e, p, snapshot)
	}
}

func (j *Jobs) Control(ctx context.Context, db *sql.DB, id, op string, action Action) (any, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	p := configured()
	e := j.current(id, p)
	if p.Endpoint == "" {
		return nil, errors.New("configuración de IA deshabilitada o inválida")
	}
	scope := j.scope(id, p)
	if action.Scope != scope {
		return nil, errors.New("el alcance o proveedor de IA ha cambiado")
	}
	if op == "quick-filters-consent" && !action.Consent {
		j.stop(id)
		return State{Settings: p.Settings, Scope: scope}, nil
	}
	snapshot, err := cases.ReadIndexVersion(ctx, db)
	if err != nil {
		return nil, err
	}
	switch op {
	case "quick-filters-consent":
		if e == nil {
			e = &entry{}
			j.entries[id] = e
			j.start(id, e, p, snapshot)
		} else if snapshot.Sources > e.state.Version {
			j.start(id, e, p, snapshot)
		}
	case "quick-filters-retry":
		if e == nil {
			return nil, errors.New("autoriza el análisis de IA para este caso")
		}
		if e.state.Phase == "failed" || snapshot.Sources > e.state.Version {
			j.start(id, e, p, snapshot)
		}
	case "quick-filters-apply":
		if e == nil || e.state.Phase != "ready" || e.state.Version != snapshot.Sources ||
			action.Version != snapshot.Sources || action.Result != e.state.Result || action.Index < 0 || action.Index >= len(e.state.Suggestions) {
			return nil, errors.New("la propuesta de IA ya no está disponible")
		}
		return e.state.Suggestions[action.Index], nil
	}
	return e.state, nil
}

func (j *Jobs) start(id string, e *entry, p provider, snapshot cases.IndexVersion) {
	if e.job != nil {
		e.job.cancel()
		e.job = nil
	}
	_, partitions := partitionLayout(snapshot.Events)
	e.state = State{
		Settings: p.Settings, Scope: j.scope(id, p), Consent: true, Phase: "idle",
		Version: snapshot.Sources, Total: snapshot.Events, Partitions: partitions,
	}
	if snapshot.Events == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	task := &job{cancel}
	e.job, e.state.Phase = task, "running"
	go j.run(ctx, id, p, snapshot, task)
}

func (j *Jobs) run(ctx context.Context, id string, p provider, snapshot cases.IndexVersion, task *job) {
	defer task.cancel()
	select {
	case j.workers <- struct{}{}:
		defer func() { <-j.workers }()
	case <-ctx.Done():
		return
	}
	db, err := j.store.Open(id)
	var suggestions []Suggestion
	if err == nil {
		defer db.Close()
		update := func(processed, sent int64) error {
			v, err := cases.ReadIndexVersion(ctx, db)
			if err != nil {
				return err
			}
			j.mu.Lock()
			defer j.mu.Unlock()
			e := j.current(id, configured())
			if v != snapshot || e == nil || e.job != task || ctx.Err() != nil {
				return context.Canceled
			}
			e.state.Processed, e.state.Sent = processed, sent
			return nil
		}
		suggestions, err = analyze(ctx, db, snapshot, p, update)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	e := j.current(id, configured())
	if e == nil || e.job != task || ctx.Err() != nil {
		return
	}
	if err == nil {
		v, check := cases.ReadIndexVersion(ctx, db)
		if check != nil || v != snapshot {
			err = errors.New("la versión del índice cambió durante el análisis")
		}
	}
	e.job = nil
	if err != nil {
		e.state.Phase, e.state.Error = "failed", publicError(err)
		return
	}
	e.state.Phase, e.state.Result, e.state.Suggestions = "ready", rand.Text(), suggestions
}
