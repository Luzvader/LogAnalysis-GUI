// Run from the repository root with go run ./cmd/package [-os linux -arch amd64].
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Luzvader/LogAnalysis-GUI/internal/assistant"
)

func main() {
	goos := flag.String("os", runtime.GOOS, "windows, linux o darwin")
	arch := flag.String("arch", runtime.GOARCH, "amd64 o arm64")
	flag.Parse()
	if err := build(*goos, *arch); err != nil {
		log.Fatal(err)
	}
}

func build(goos, arch string) error {
	release := assistant.RTK(goos, arch)
	if release.URL == "" {
		return fmt.Errorf("destino no admitido %s/%s", goos, arch)
	}
	name := "LogAnalysis"
	if goos == "windows" {
		name += ".exe"
	}
	if err := os.MkdirAll("dist", 0755); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("dist", ".package-")
	if err != nil {
		return err
	}
	defer os.Remove(dir)
	exe := filepath.Join(dir, name)
	defer os.Remove(exe)
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", exe, ".")
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+arch, "CGO_ENABLED=0")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}

	client := http.Client{Timeout: 2 * time.Minute}
	res, err := client.Get(release.URL)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("descarga de RTK OSS: HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return err
	}
	files, err := extract(data, release)
	if err != nil {
		return err
	}
	files[name], err = os.ReadFile(exe)
	if err != nil {
		return err
	}
	files["LICENSE"], err = os.ReadFile("LICENSE")
	if err != nil {
		return err
	}
	files["LICENSE-RULES.txt"], err = os.ReadFile("internal/localrules/public/yara/LICENSE")
	if err != nil {
		return err
	}
	files["LICENSE-DEPENDENCIES.txt"], err = licenses(cmd.Env)
	if err != nil {
		return err
	}
	if err := addPackageFiles(".", files); err != nil {
		return err
	}

	temp := filepath.Join(dir, "package.zip")
	defer os.Remove(temp)
	f, err := os.Create(temp)
	if err != nil {
		return err
	}
	digest := sha256.New()
	err = writeZIP(io.MultiWriter(f, digest), files)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	dest := filepath.Join("dist", "LogAnalysis-"+goos+"-"+arch+".zip")
	if err = os.Rename(temp, dest); err != nil {
		return err
	}
	fmt.Printf("%x  %s\n", digest.Sum(nil), dest)
	return nil
}

func addPackageFiles(root string, files map[string][]byte) error {
	docs, err := os.Lstat(filepath.Join(root, "docs"))
	if err != nil {
		return err
	}
	if !docs.IsDir() {
		return errors.New("docs debe ser un directorio")
	}
	for _, name := range []string{"README.md", "docs/INSTALACION.md"} {
		path := filepath.Join(root, filepath.FromSlash(name))
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s debe ser un archivo regular", name)
		}
		files[name], err = os.ReadFile(path)
		if err != nil {
			return err
		}
	}

	ctfs := filepath.Join(root, "CTFs")
	return filepath.WalkDir(ctfs, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == ctfs && !entry.IsDir() {
			return errors.New("CTFs debe ser un directorio")
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(name)], err = os.ReadFile(path)
		return err
	})
}

func licenses(env []string) ([]byte, error) {
	list := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}|{{.Dir}}{{end}}{{end}}", ".")
	list.Env = env
	out, err := list.Output()
	if err != nil {
		return nil, err
	}
	var result bytes.Buffer
	items := strings.Split(strings.TrimSpace(string(out)), "\n")
	slices.Sort(items)
	items = append(slices.Compact(items), "Go "+runtime.Version()+"|"+runtime.GOROOT())
	for _, item := range items {
		mod, dir, ok := strings.Cut(strings.TrimSpace(item), "|")
		if !ok {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !(strings.HasPrefix(name, "LICENSE") || strings.HasPrefix(name, "NOTICE") || name == "COPYING") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&result, "%s · %s\n\n%s\n\n", mod, name, data)
		}
	}
	return result.Bytes(), nil
}

// Only the pinned archive may be decompressed. Never extract paths from the download.
func extract(data []byte, release assistant.RTKRelease) (map[string][]byte, error) {
	if fmt.Sprintf("%x", sha256.Sum256(data)) != release.ArchiveSHA {
		return nil, errors.New("SHA-256 del archivo RTK incorrecto")
	}
	files := map[string][]byte{}
	name := "rtk"
	if strings.HasSuffix(release.URL, ".zip") {
		name += ".exe"
		z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, err
		}
		for _, k := range []string{name, "LICENSE"} {
			f, err := z.Open(k)
			if err != nil {
				return nil, err
			}
			files[k], err = io.ReadAll(f)
			f.Close()
			if err != nil {
				return nil, err
			}
		}
	} else {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		tarball := tar.NewReader(gz)
		for {
			h, err := tarball.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			if h.Typeflag == tar.TypeReg && (h.Name == name || h.Name == "LICENSE") {
				files[h.Name], err = io.ReadAll(tarball)
				if err != nil {
					return nil, err
				}
			}
		}
	}
	if len(files["LICENSE"]) == 0 || fmt.Sprintf("%x", sha256.Sum256(files[name])) != release.BinarySHA {
		return nil, errors.New("falta la licencia de RTK o el ejecutable no coincide")
	}
	return map[string][]byte{name: files[name], "LICENSE-RTK": files["LICENSE"]}, nil
}

func writeZIP(out io.Writer, files map[string][]byte) error {
	z := zip.NewWriter(out)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		h := zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)}
		switch name {
		case "LogAnalysis", "LogAnalysis.exe", "rtk", "rtk.exe":
			h.SetMode(0755)
		default:
			h.SetMode(0644)
		}
		w, err := z.CreateHeader(&h)
		if err != nil {
			return err
		}
		if _, err = w.Write(files[name]); err != nil {
			return err
		}
	}
	return z.Close()
}
