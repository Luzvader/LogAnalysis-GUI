package assistant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	fieldName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9._-]{0,62}$`)
	excluded  = regexp.MustCompile(`(?i)(^raw$|password|token|secret|credential|api[._-]?key)`)
	label     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_./ -]{0,39}$`)
	ipLabel   = regexp.MustCompile(`[0-9]{1,3}(\.[0-9]{1,3}){3}`)
)

func allowed(field, value string) bool {
	switch field {
	case "vendor", "action", "protocol":
		return label.MatchString(value) && strings.TrimSpace(value) == value && !strings.Contains(value, "  ")
	case "src_ip", "dst_ip":
		ip, err := netip.ParseAddr(value)
		return err == nil && ip.Zone() == ""
	case "dst_port":
		_, err := strconv.ParseUint(value, 10, 16)
		return err == nil && len(value) <= 5
	}
	return false
}

func selectData(d Data, explain, omitIPs bool) Data {
	picked := Data{Total: d.Total, Undated: d.Undated, Counts: make(map[string]map[string]int64)}
	fields := []string{"vendor", "action", "protocol", "src_ip", "dst_ip", "dst_port"}
	if !explain {
		fields = slices.Concat(fields, []string{"timestamp", "src_port", "rule", "bytes"}, d.Fields)
	}
	for _, field := range fields {
		if len(picked.Fields) >= 80 {
			break
		}
		if !fieldName.MatchString(field) || excluded.MatchString(field) || slices.Contains(picked.Fields, field) || !slices.Contains(d.Fields, field) {
			continue
		}
		if omitIPs && (field == "src_ip" || field == "dst_ip" || ipLabel.MatchString(field)) {
			continue
		}
		picked.Fields = append(picked.Fields, field)
		var values []string
		for v, n := range d.Counts[field] {
			if n > 0 && n <= d.Total && allowed(field, v) && (!omitIPs || !ipLabel.MatchString(v)) {
				values = append(values, v)
			}
		}
		if len(values) == 0 {
			continue
		}
		counts := d.Counts[field]
		slices.SortFunc(values, func(a, b string) int {
			if counts[a] > counts[b] {
				return -1
			}
			if counts[a] < counts[b] {
				return 1
			}
			return strings.Compare(a, b)
		})
		picked.Counts[field] = make(map[string]int64)
		for _, v := range values[:min(10, len(values))] {
			picked.Counts[field][v] = counts[v]
		}
	}
	return picked
}

func compact(ctx context.Context, d Data) (string, bool) {
	prefix := "Total=" + strconv.FormatInt(d.Total, 10)
	if d.Undated != nil {
		prefix += " undated=" + strconv.FormatInt(*d.Undated, 10)
	}
	prefix += " fields=" + strings.Join(d.Fields, ",") + " top="
	plain, _ := json.Marshal(d.Counts)
	if len(d.Counts) > 0 {
		if s, ok := rtkCounts(ctx, plain); ok {
			return prefix + s, true
		}
	}
	return prefix + string(plain), false
}

// Pinned RTK OSS v1.4.0 releases. Never search PATH or execute a user-supplied command.
func rtkCounts(ctx context.Context, plain []byte) (string, bool) {
	digest := RTK(runtime.GOOS, runtime.GOARCH).BinarySHA
	app, err := os.Executable()
	if err != nil || digest == "" {
		return "", false
	}
	name := filepath.Join(filepath.Dir(app), "rtk")
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	f, err := os.Open(name)
	if err != nil {
		return "", false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, 32<<20)); err != nil || hex.EncodeToString(h.Sum(nil)) != digest {
		return "", false
	}

	timeout, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(timeout, name, "json", "-")
	cmd.Dir = filepath.Dir(name)
	cmd.Env = []string{"RTK_TELEMETRY_DISABLED=1", "RTK_SUPPRESS_HOOK_WARNING=1", "RTK_RECALL=0", "RTK_DB_PATH=:memory:", "NO_COLOR=1"}
	var input bytes.Buffer
	if json.Indent(&input, plain, "", "  ") != nil {
		return "", false
	}
	cmd.Stdin = &input
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	// RTK may truncate or summarize. Accept only a lossless change in punctuation.
	compact := strings.NewReplacer("{ ", "{", " }", "}", ": ", "=").Replace(strings.Join(strings.Fields(string(out)), " "))
	if compact != strings.NewReplacer(`":`, "=", `"`, "", ",", " ").Replace(string(plain)) {
		return "", false
	}
	return compact, true
}
