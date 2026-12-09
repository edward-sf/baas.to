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

func TestWorkerAndMigrateMissingEnvErrors(t *testing.T) {
	t.Setenv("BAAS_DATABASE_URL", "")
	t.Setenv("BAAS_MIGRATOR_DATABASE_URL", "")

	workerCmd := NewRootCmd()
	workerCmd.SetArgs([]string{"worker"})
	if err := workerCmd.Execute(); err == nil || !strings.Contains(err.Error(), "BAAS_DATABASE_URL") {
		t.Fatalf("worker error = %v, want missing BAAS_DATABASE_URL error", err)
	}

	migrateUpCmd := NewRootCmd()
	migrateUpCmd.SetArgs([]string{"migrate", "up"})
	if err := migrateUpCmd.Execute(); err == nil || !strings.Contains(err.Error(), "BAAS_MIGRATOR_DATABASE_URL") {
		t.Fatalf("migrate up error = %v, want missing BAAS_MIGRATOR_DATABASE_URL error", err)
	}

	t.Setenv("BAAS_MIGRATOR_DATABASE_URL", "postgres://baas_migrator:dev@127.0.0.1:5432/baas")
	badDirCmd := NewRootCmd()
	badDirCmd.SetArgs([]string{"migrate", "up", "--dir", filepath.Join(t.TempDir(), "does-not-exist")})
	if err := badDirCmd.Execute(); err == nil || !strings.Contains(err.Error(), "migrations directory") {
		t.Fatalf("migrate up with bad dir error = %v, want migrations directory error", err)
	}
}

func TestResolveMigrationsFSEmbeddedDefault(t *testing.T) {
	t.Parallel()

	fsys, label, err := resolveMigrationsFS("")
	if err != nil {
		t.Fatalf("resolveMigrationsFS(\"\") error = %v", err)
	}
	if label != "embedded" {
		t.Fatalf("label = %q, want %q", label, "embedded")
	}
	f, err := fsys.Open("00001_initial_schema.sql")
	if err != nil {
		t.Fatalf("embedded migrations FS missing 00001_initial_schema.sql: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close embedded migration file: %v", err)
	}
}
