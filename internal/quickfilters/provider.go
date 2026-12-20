package quickfilters

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const instruction = `Suggest up to eight useful exact equality filters for exploring this single firewall partition. Use only action, protocol and dst_port and only exact values listed in each field's values. Counts are separate marginals, and cannot confirm joint matches. Return only JSON {"suggestions":[{"filters":{"action":"deny","dst_port":"443"}}]}. Use an empty list when no useful filters exist. Never run or suggest actions, commands or detections.`

type providerError string

func (err providerError) Error() string { return string(err) }

func publicError(err error) string {
	var p providerError
	if errors.As(err, &p) {
		return p.Error()
	}
	return "No se pudo completar el análisis del índice."
}

var client = http.Client{
	Timeout:       90 * time.Second,
	Transport:     &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (p provider) propose(ctx context.Context, data partition) ([]map[string]string, error) {
	summary, _ := json.Marshal(data)
	type message struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	body, _ := json.Marshal(map[string]any{
		"model": p.Model, "messages": []message{{"system", instruction}, {"user", string(summary)}},
		"response_format": map[string]string{"type": "json_object"}, "max_completion_tokens": 640,
	})
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, providerError("No se pudo crear el envío de IA.")
	}
	if r.URL.Hostname() == "localhost" {
		r.Host = r.URL.Host
		if r.URL.Scheme == "http" {
			r.URL.Host = strings.Replace(r.URL.Host, "localhost", "127.0.0.1", 1)
		}
	}
	r.Header.Set("Content-Type", "application/json")
	if p.key != "" {
		r.Header.Set("Authorization", "Bearer "+p.key)
	}
	if configured() != p || ctx.Err() != nil {
		return nil, context.Canceled
	}
	resp, err := client.Do(r)
	if err != nil {
		return nil, providerError("No se pudo conectar al proveedor de IA.")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, providerError(fmt.Sprintf("El proveedor de IA devolvió HTTP %d.", resp.StatusCode))
	}
	const limit = 128 << 10
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(b) > limit {
		return nil, providerError("Respuesta de IA incompleta o mayor de 128 KiB.")
	}
	var reply struct {
		Choices []struct {
			Message struct{ Content string }
			Finish  string `json:"finish_reason"`
		}
	}
	var result struct {
		Suggestions []struct{ Filters map[string]string } `json:"suggestions"`
	}
	invalid := providerError("El proveedor de IA devolvió un resultado inválido o truncado.")
	if json.Unmarshal(b, &reply) != nil || len(reply.Choices) == 0 || reply.Choices[0].Finish == "length" {
		return nil, invalid
	}
	dec := json.NewDecoder(strings.NewReader(reply.Choices[0].Message.Content))
	dec.DisallowUnknownFields()
	if dec.Decode(&result) != nil || dec.Decode(new(any)) != io.EOF || result.Suggestions == nil || len(result.Suggestions) > maxSuggestions {
		return nil, invalid
	}
	out := make([]map[string]string, len(result.Suggestions))
	for i, suggestion := range result.Suggestions {
		out[i] = suggestion.Filters
	}
	return out, nil
}
