package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRootCommandSubcommands(t *testing.T) {
	t.Parallel()

	root := NewRootCmd()
	want := []string{"serve", "worker", "migrate", "openapi", "version"}

	registered := make(map[string]bool)
	for _, sub := range root.Commands() {
		registered[sub.Name()] = true
	}

	for _, name := range want {
		if !registered[name] {
			t.Errorf("subcommand %q not registered on root command", name)
		}
	}
}

func TestVersionCommand(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&stdout)
	root.SetArgs([]string{"version"})

	if err := root.Execute(); err != nil {
		t.Fatalf("version command failed: %v", err)
	}
	if !strings.HasPrefix(stdout.String(), "baas ") {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}
}

func TestOpenAPICommandStdoutAndFile(t *testing.T) {
	t.Parallel()

	var stdout bytes.Buffer
	root := NewRootCmd()
	root.SetOut(&stdout)
	root.SetArgs([]string{"openapi"})

	if err := root.Execute(); err != nil {
		t.Fatalf("openapi stdout command failed: %v", err)
	}

	var doc struct {
		OpenAPI string `json:"openapi"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("json.Unmarshal(stdout) error = %v", err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.1.") {
		t.Fatalf("openapi version = %q, want 3.1.x", doc.OpenAPI)
	}

	outFile := filepath.Join(t.TempDir(), "openapi.json")
	rootFile := NewRootCmd()
	rootFile.SetArgs([]string{"openapi", "--out", outFile})
	if err := rootFile.Execute(); err != nil {
		t.Fatalf("openapi --out command failed: %v", err)
	}

	written, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	if !bytes.Equal(written, stdout.Bytes()) {
		t.Fatal("openapi --out output differs from stdout output")
	}
}
