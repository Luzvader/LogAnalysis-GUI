package quickfilters

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math/bits"
	"sort"
	"strconv"
	"strings"

	"github.com/Luzvader/LogAnalysis-GUI/internal/cases"
)

const partitionSize = 4096
const maxPartitions = 64
const maxValues = 48
const maxCandidates = 32 // One bit per candidate during the exact count.
const maxSuggestions = 8

var fields = []string{"action", "protocol", "dst_port"}

func partitionLayout(events int64) (size, count int64) {
	if events <= 0 {
		return partitionSize, 0
	}
	size = max(partitionSize, (events-1)/maxPartitions+1)
	return size, (events-1)/size + 1
}

type histogram struct {
	Values  map[string]int `json:"values"`
	Other   int            `json:"other"`
	Missing int            `json:"missing"`
}

type partition struct {
	Index  int64                 `json:"partition"`
	Events int                   `json:"events"`
	Total  int64                 `json:"total"`
	Fields map[string]*histogram `json:"fields"`
}

type candidate struct {
	filters map[string]string
	weight  int
	key     string
	count   int64
}

func allowed(field, value string) bool {
	switch field {
	case "action":
		switch strings.ToLower(value) {
		case "accept", "allow", "block", "built", "close", "create", "deny", "discard", "drop", "pass", "permit", "reject", "reset", "reset-both", "reset-client", "reset-server", "timeout":
			return true
		}
	case "protocol":
		switch strings.ToLower(value) {
		case "6", "17", "1", "58", "tcp", "udp", "icmp", "icmp6", "icmpv6", "sctp", "gre", "esp", "ah", "igmp":
			return true
		}
	case "dst_port":
		n, err := strconv.ParseUint(value, 10, 16)
		return err == nil && strconv.FormatUint(n, 10) == value
	}
	return false
}

func (h *histogram) limit() {
	if len(h.Values) <= maxValues {
		return
	}
	keys := make([]string, 0, len(h.Values))
	for k := range h.Values {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := h.Values[keys[i]], h.Values[keys[j]]
		return a > b || a == b && keys[i] < keys[j]
	})
	for _, k := range keys[maxValues:] {
		h.Other += h.Values[k]
		delete(h.Values, k)
	}
}

func (p partition) proposal(filters map[string]string) (candidate, bool) {
	if len(filters) < 1 || len(filters) > len(fields) {
		return candidate{}, false
	}
	weight := p.Events
	for field, value := range filters {
		h := p.Fields[field]
		if h == nil || h.Values[value] == 0 {
			return candidate{}, false
		}
		weight = min(weight, h.Values[value])
	}
	key, _ := json.Marshal(filters)
	return candidate{filters: filters, weight: weight, key: string(key)}, true
}

func analyze(ctx context.Context, db *sql.DB, snapshot cases.IndexVersion, provider provider, update func(int64, int64) error) ([]Suggestion, error) {
	size, count := partitionLayout(snapshot.Events)
	p := partition{Total: snapshot.Events}
	reset := func() {
		p.Events, p.Fields = 0, make(map[string]*histogram, len(fields))
		for _, field := range fields {
			p.Fields[field] = &histogram{Values: make(map[string]int)}
		}
	}
	reset()
	var processed, sent int64
	candidates := make([]candidate, 0, maxCandidates)
	flush := func() error {
		p.Index++
		for _, h := range p.Fields {
			h.limit()
		}
		if err := update(processed, sent); err != nil {
			return err
		}
		proposals, err := provider.propose(ctx, p)
		if err != nil {
			return err
		}
		sent++
		if err := update(processed, sent); err != nil {
			return err
		}
		for _, proposal := range proposals {
			c, ok := p.proposal(proposal)
			if !ok {
				continue
			}
			for i, old := range candidates {
				if old.key == c.key {
					c.weight = min(c.weight, old.weight)
					candidates = append(candidates[:i], candidates[i+1:]...)
					break
				}
			}
			candidates = append(candidates, c)
			sort.Slice(candidates, func(i, j int) bool {
				a, b := candidates[i], candidates[j]
				return a.weight < b.weight || a.weight == b.weight && a.key < b.key
			})
			candidates = candidates[:min(len(candidates), maxCandidates)]
		}
		reset()
		return nil
	}
	err := cases.WalkPartitions(ctx, db, snapshot, fields, func(n int, value func(int, int) string) error {
		for i := 0; i < n; i++ {
			for k, field := range fields {
				s, h := value(k, i), p.Fields[field]
				switch {
				case s == "":
					h.Missing++
				case allowed(field, s):
					h.Values[s]++
				default:
					h.Other++
				}
			}
			p.Events++
			processed++
			if int64(p.Events) == size || processed == snapshot.Events {
				if err := flush(); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if processed != p.Total || p.Events != 0 || sent != count {
		return nil, errors.New("cobertura incompleta del análisis IA")
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	var anyValue [3]uint32
	var matching [3]map[string]uint32
	for k, field := range fields {
		matching[k] = make(map[string]uint32)
		for i, c := range candidates {
			bit := uint32(1) << i
			if value := c.filters[field]; value != "" {
				matching[k][value] |= bit
			} else {
				anyValue[k] |= bit
			}
		}
	}
	err = cases.WalkPartitions(ctx, db, snapshot, fields, func(n int, value func(int, int) string) error {
		for i := 0; i < n; i++ {
			mask := ^uint32(0)
			for k := range fields {
				mask &= anyValue[k] | matching[k][value(k, i)]
				if mask == 0 {
					break
				}
			}
			for mask != 0 {
				candidates[bits.TrailingZeros32(mask)].count++
				mask &= mask - 1
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]Suggestion, 0, maxSuggestions)
	for _, c := range candidates {
		if c.count != 0 {
			out = append(out, Suggestion{Filters: c.filters, Count: c.count})
			if len(out) == maxSuggestions {
				break
			}
		}
	}
	return out, nil
}
