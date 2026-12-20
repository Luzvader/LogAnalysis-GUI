package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Luzvader/LogAnalysis-GUI/internal/assistant"
)

func TestPackage(t *testing.T) {
	root := t.TempDir()
	docs := map[string][]byte{
		"README.md":           []byte("# LogAnalysis\n\n## Inicio rápido\n"),
		"docs/INSTALACION.md": []byte("# Instalación\r\nGuía de prueba.\r\n"),
		"CTFs/README.md":      []byte("# Retos\n\n[Inicio rápido](../README.md#inicio-rápido)\n"),
		"CTFs/lab/notas.txt":  []byte("Ejemplo sintético\n"),
	}
	for name, content := range docs {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "docs"), filepath.Join(root, "CTFs", "enlace")); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
		t.Logf("No se pudo crear el enlace de prueba: %v", err)
	}
	for _, goos := range []string{"windows", "linux"} {
		app := "LogAnalysis"
		name := "rtk"
		if goos == "windows" {
			app += ".exe"
			name += ".exe"
		}
		var source bytes.Buffer
		entries := map[string][]byte{name: []byte("rtk"), "LICENSE": []byte("rtk-license"), "other": []byte("ignored")}
		if goos == "windows" {
			if err := writeZIP(&source, entries); err != nil {
				t.Fatal(err)
			}
		} else {
			gz := gzip.NewWriter(&source)
			tw := tar.NewWriter(gz)
			for k, v := range entries {
				if err := tw.WriteHeader(&tar.Header{Name: k, Size: int64(len(v))}); err != nil {
					t.Fatal(err)
				}
				if _, err := tw.Write(v); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if err := gz.Close(); err != nil {
				t.Fatal(err)
			}
		}
		release := assistant.RTK(goos, "amd64")
		if _, err := extract(source.Bytes(), release); err == nil {
			t.Fatal("untrusted archive accepted")
		}
		release.ArchiveSHA = fmt.Sprintf("%x", sha256.Sum256(source.Bytes()))
		if _, err := extract(source.Bytes(), release); err == nil {
			t.Fatal("untrusted executable accepted")
		}
		release.BinarySHA = fmt.Sprintf("%x", sha256.Sum256(entries[name]))
		files, err := extract(source.Bytes(), release)
		if err != nil {
			t.Fatal(err)
		}
		files[app] = []byte("app")
		files["LICENSE"] = []byte("app-license")
		if err := addPackageFiles(root, files); err != nil {
			t.Fatal(err)
		}
		for name, want := range docs {
			if !bytes.Equal(files[name], want) {
				t.Fatalf("incorrect contents: %s", name)
			}
		}
		var output bytes.Buffer
		if err := writeZIP(&output, files); err != nil {
			t.Fatal(err)
		}
		z, err := zip.NewReader(bytes.NewReader(output.Bytes()), int64(output.Len()))
		if err != nil {
			t.Fatal(err)
		}
		if len(z.File) != 4+len(docs) {
			t.Fatalf("expected %d files, got %d", 4+len(docs), len(z.File))
		}
		for _, file := range z.File {
			f, err := file.Open()
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(f)
			f.Close()
			if err != nil || !bytes.Equal(data, files[file.Name]) {
				t.Fatalf("invalid entry %s", file.Name)
			}
			mode := os.FileMode(0644)
			if file.Name == name || file.Name == app {
				mode = 0755
			}
			if file.Mode() != mode {
				t.Fatalf("wrong mode: %s", file.Name)
			}
		}
		if string(files["LICENSE-RTK"]) != "rtk-license" || string(files[name]) != "rtk" {
			t.Fatal("missing RTK or its license")
		}
	}
}
