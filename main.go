package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Luzvader/LogAnalysis-GUI/internal/assistant"
	"github.com/Luzvader/LogAnalysis-GUI/internal/cases"
	"github.com/Luzvader/LogAnalysis-GUI/internal/localrules"
	"github.com/Luzvader/LogAnalysis-GUI/internal/quickfilters"
	"github.com/Luzvader/LogAnalysis-GUI/internal/rules"
)

//go:embed web/*
var assets embed.FS

type app struct {
	store  cases.Store
	secret string
	remote bool
	quick  *quickfilters.Jobs
}

func (a app) handler() http.Handler {
	a.quick = quickfilters.New(a.store)
	sub, _ := fs.Sub(assets, "web")
	files := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			files.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" {
			http.Error(w, "solo POST", 405)
			return
		}
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		op := strings.TrimPrefix(r.URL.Path, "/api/")
		if op == "export" {
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "formulario inválido", 400)
				return
			}
			key = r.PostForm.Get("key")
		}
		if a.secret == "" || subtle.ConstantTimeCompare([]byte(key), []byte(a.secret)) != 1 {
			http.Error(w, "clave de acceso incorrecta", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		value, err := a.api(w, r, op)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if op != "export" {
			_ = json.NewEncoder(w).Encode(value)
		}
	})
}

func (a app) api(w http.ResponseWriter, r *http.Request, op string) (any, error) {
	ctx := r.Context()
	var in struct {
		Name       string
		View       cases.View
		ViewChange *cases.ViewChange
		Rule       cases.Rule
		WithAuthor bool
		Mark       cases.Mark
		Query      cases.Query
		Library    bool
		AI         assistant.Request
		Quick      quickfilters.Action
	}
	if op != "add" && op != "import" && op != "export" {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 3<<20))
		if err := dec.Decode(&in); err != nil {
			return nil, err
		}
	}
	switch op {
	case "library":
		return localrules.List(), nil
	case "list":
		list, err := a.store.List(ctx)
		return map[string]any{
			"Cases": list, "Endpoint": interactiveEndpoint(), "Model": os.Getenv("LOGANALYSIS_AI_MODEL"),
			"EndpointManaged": os.Getenv("LOGANALYSIS_AI_ENDPOINT") != "", "Remote": a.remote,
			"QuickFilters": quickfilters.Enabled(),
		}, err
	case "ai-settings", "ai-models":
		if a.remote && interactiveEndpoint() == "" {
			return nil, errors.New("configura LOGANALYSIS_AI_ENDPOINT en el servidor")
		}
		if op == "ai-models" {
			return assistant.LocalModels(ctx, in.AI.Endpoint)
		}
		return true, assistant.CheckConnection(in.AI.Endpoint, in.AI.Model)
	case "new":
		return a.store.Create(ctx, in.Name, cases.View{}, nil)
	case "import":
		return a.store.Import(ctx, r.Body)
	}
	id := r.URL.Query().Get("id")
	if op == "quick-filters" {
		return a.quick.Status(id)
	}
	db, e := a.store.Open(id)
	if e != nil {
		return nil, e
	}
	defer db.Close()
	switch op {
	case "info":
		return cases.Info(ctx, db, id)
	case "members":
		return cases.SourceMembers(ctx, db, in.Query.Filter.Source)
	case "save":
		if in.ViewChange != nil {
			return cases.SaveViewChange(ctx, db, *in.ViewChange)
		}
		return true, cases.Save(ctx, db, in.View)
	case "mark":
		return cases.SetMark(ctx, db, in.Mark)
	case "add":
		source, err := cases.Add(ctx, filepath.Join(a.store.Root, id), db, r.URL.Query().Get("name"), r.Body, "")
		if err == nil {
			a.quick.SourcesChanged(id, db)
		}
		return source, err
	case "quick-filters-consent", "quick-filters-retry", "quick-filters-apply":
		return a.quick.Control(ctx, db, id, op, in.Quick)
	case "search":
		return cases.Search(ctx, db, in.Query)
	case "summary":
		return cases.Summarize(ctx, db, in.Query)
	case "coverage":
		var groups []string
		if in.Library {
			groups = []string{"raw"}
			for _, rule := range localrules.List() {
				groups = append(groups, rule.Fields...)
			}
		}
		return cases.CountCoverage(ctx, db, in.Query.Filter, groups)
	case "run":
		match, err := rules.Compile(in.Rule.Kind, in.Rule.Source)
		if err != nil {
			return nil, err
		}
		n, err := cases.Run(ctx, db, in.Rule, match)
		if err != nil || !in.WithAuthor {
			return n, err
		}
		return map[string]any{"Count": n, "Author": rules.Authors(in.Rule.Kind, in.Rule.Source)}, nil
	case "ai":
		if a.remote && interactiveEndpoint() == "" {
			return nil, errors.New("configura LOGANALYSIS_AI_ENDPOINT en el servidor")
		}
		c, err := cases.Info(ctx, db, id)
		if err != nil {
			return nil, err
		}
		q := in.Query
		q.Charts = []string{"action", "vendor", "protocol", "dst_port"}
		if !in.AI.OmitIPs {
			q.Charts = append(q.Charts, "src_ip", "dst_ip")
		}
		s, err := cases.Summarize(ctx, db, q)
		if err != nil {
			return nil, err
		}
		data := assistant.Data{Total: s.Total, Fields: c.Fields, Counts: s.Counts}
		if in.AI.Explain {
			data.Undated = &s.Undated
		}
		return assistant.Run(ctx, in.AI, data)
	case "export":
		c, err := cases.Info(ctx, db, id)
		if err != nil {
			return nil, err
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", "attachment; filename=case-"+id+".zip")
		if err = a.store.Export(ctx, w, c); err != nil {
			log.Print("exportación interrumpida: ", err)
			panic(http.ErrAbortHandler)
		}
		return nil, nil
	}
	return nil, errors.New("operación desconocida")
}

func interactiveEndpoint() string {
	ep := os.Getenv("LOGANALYSIS_AI_ENDPOINT")
	if assistant.CheckEndpoint(ep) != nil {
		return ""
	}
	return ep
}

func openURL(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return
		}
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Run(); err != nil {
		log.Print("Abre el enlace manualmente.")
	}
}
func main() {
	config, e := os.UserConfigDir()
	if e != nil {
		log.Fatal(e)
	}
	dir := flag.String("data", filepath.Join(config, "LogAnalysis", "cases"), "Directorio privado de casos")
	listen := flag.String("listen", "127.0.0.1:8787", "IP y puerto de escucha")
	cert := flag.String("cert", "", "Certificado PEM para HTTPS")
	key := flag.String("key", "", "Clave privada PEM de HTTPS")
	headless := flag.Bool("no-browser", false, "No abrir el navegador")
	flag.Parse()
	if e = os.MkdirAll(*dir, 0700); e != nil {
		log.Fatal(e)
	}
	l, e := net.Listen("tcp", *listen)
	if e != nil {
		log.Fatal(e)
	}
	defer l.Close()
	remote := !l.Addr().(*net.TCPAddr).IP.IsLoopback()
	secret := os.Getenv("LOGANALYSIS_TOKEN")
	scheme := "http"
	if *cert != "" || *key != "" {
		scheme = "https"
	}
	if remote && (len(secret) < 32 || *cert == "" || *key == "") {
		log.Fatal("En red se requieren -cert, -key y LOGANALYSIS_TOKEN de al menos 32 caracteres. También puedes usar un túnel SSH a localhost.")
	}
	url := scheme + "://" + l.Addr().String() + "/"
	if secret == "" {
		secret = rand.Text()
		url += "#" + secret
	}
	fmt.Printf("LogAnalysis · acceso privado %s\nCasos en %s\nCtrl+C para detener el servidor.\n", url, *dir)
	srv := &http.Server{Handler: app{store: cases.Store{Root: *dir}, secret: secret, remote: remote}.handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32768}
	if !*headless && !remote {
		go openURL(url)
	}
	if scheme == "https" {
		e = srv.ServeTLS(l, *cert, *key)
	} else {
		e = srv.Serve(l)
	}
	if e != nil && e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
