package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type LocalModel struct {
	ID     string `json:"id"`
	Loaded bool   `json:"loaded,omitempty"`
}

// LocalModels reads the model catalog from the selected loopback provider.
func LocalModels(ctx context.Context, endpoint string) ([]LocalModel, error) {
	if err := CheckEndpoint(endpoint); err != nil {
		return nil, err
	}
	u, _ := url.Parse(endpoint)
	host := u.Hostname()
	if !strings.EqualFold(host, "localhost") && !net.ParseIP(host).IsLoopback() {
		return nil, errors.New("la detección requiere un proveedor local en este equipo")
	}
	transport := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10}
	if strings.EqualFold(host, "localhost") {
		// Keep the HTTP host and TLS name while avoiding external DNS for localhost.
		transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
		}
	}
	client := &http.Client{
		Timeout:       3 * time.Second,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	path := u.Path
	u.Path, u.RawPath = strings.TrimSuffix(path, "/chat/completions")+"/models", ""
	var listing struct{ Data []struct{ ID string } }
	if err := readModelList(ctx, client, u.String(), &listing); err != nil {
		return nil, err
	}
	if listing.Data == nil {
		return nil, errors.New("el proveedor local no devolvió una lista de modelos válida")
	}
	loaded := map[string]bool{}
	if len(listing.Data) != 0 && strings.HasSuffix(path, "/v1/chat/completions") {
		// Ollama can show which models are loaded. Compatible providers can omit this endpoint.
		u.Path = strings.TrimSuffix(path, "/v1/chat/completions") + "/api/ps"
		probe, cancel := context.WithTimeout(ctx, 600*time.Millisecond)
		var running struct {
			Models []struct{ Name, Model string }
		}
		if readModelList(probe, client, u.String(), &running) == nil {
			for _, model := range running.Models {
				loaded[model.Name] = true
				loaded[model.Model] = true
			}
		}
		cancel()
	}
	models := make([]LocalModel, 0, len(listing.Data))
	seen := map[string]bool{}
	for _, entry := range listing.Data {
		id := entry.ID
		if id == "" || len(id) > 160 || strings.TrimSpace(id) != id || strings.ContainsAny(id, "\x00\r\n") || seen[id] {
			continue
		}
		seen[id] = true
		models = append(models, LocalModel{ID: id, Loaded: loaded[id]})
	}
	slices.SortFunc(models, func(a, b LocalModel) int {
		if a.Loaded != b.Loaded {
			if a.Loaded {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return models, nil
}

func readModelList(ctx context.Context, client *http.Client, endpoint string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return errors.New("no se pudo preparar la detección de modelos")
	}
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return errors.New("no se pudo conectar al proveedor local. Comprueba que esté iniciado")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("el proveedor local devolvió HTTP %d al consultar los modelos", res.StatusCode)
	}
	const limit = 512 << 10
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(body) > limit || json.Unmarshal(body, out) != nil {
		return errors.New("el proveedor local no devolvió una lista de modelos válida")
	}
	return nil
}
