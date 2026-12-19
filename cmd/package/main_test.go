package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"testing"

	"github.com/Luzvader/LogAnalysis-GUI/internal/assistant"
)

func TestPackage(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		name := "rtk"
		if goos == "windows" {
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
		files["LogAnalysis"] = []byte("app")
		files["LICENSE"] = []byte("app-license")
		var output bytes.Buffer
		if err := writeZIP(&output, files); err != nil {
			t.Fatal(err)
		}
		z, err := zip.NewReader(bytes.NewReader(output.Bytes()), int64(output.Len()))
		if err != nil {
			t.Fatal(err)
		}
		if len(z.File) != 4 {
			t.Fatalf("expected 4 files, got %d", len(z.File))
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
			if (file.Name == name || file.Name == "LogAnalysis") != (file.Mode()&0111 != 0) {
				t.Fatalf("wrong mode: %s", file.Name)
			}
		}
		if string(files["LICENSE-RTK"]) != "rtk-license" || string(files[name]) != "rtk" {
			t.Fatal("missing RTK or its license")
		}
	}
}
