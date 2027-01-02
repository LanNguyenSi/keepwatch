package config_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/catalog"
	"github.com/LanNguyenSi/keepwatch/internal/config"
	"github.com/LanNguyenSi/keepwatch/internal/engine"
	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/execx/fake"
	"github.com/LanNguyenSi/keepwatch/internal/probes/probestest"
	"github.com/LanNguyenSi/keepwatch/internal/redact"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

// The example that `keepwatch init` writes must work with the catalog it
// ships with: every check id and parameter it names has to be known to the
// engine, or `keepwatch check` would refuse the very file `init` wrote.
func TestExampleConfigPassesEnginePrepare(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "keepwatch.yaml")
	if err := os.WriteFile(main, config.Example(), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(main)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cat, err := catalog.Base()
	if err != nil {
		t.Fatal(err)
	}
	deps := engine.Deps{Runner: fake.New(nil), FS: probestest.MemFS{}, Now: time.Now}
	if _, err := engine.Prepare(cat, cfg, deps); err != nil {
		t.Fatalf("the example configuration does not pass engine.Prepare:\n%v", err)
	}
	// The example really configures checks, so the test above exercises the id
	// and parameter validation. It ships no exception; TestExampleExceptions-
	// BlockIsValidWhenUncommented covers the exception id validation.
	if len(cfg.Checks) == 0 {
		t.Errorf("the example configures %d checks", len(cfg.Checks))
	}
	if len(cfg.Exceptions) != 0 {
		t.Errorf("the example must ship no exception, got %+v", cfg.Exceptions)
	}
	for id := range cfg.Checks {
		if !cat.Has(id) {
			t.Errorf("example check %q is not in the catalog", id)
		}
	}
	for _, e := range cfg.Exceptions {
		if !cat.Has(e.Check) {
			t.Errorf("example exception check %q is not in the catalog", e.Check)
		}
	}
}

// uncommentBlock removes the leading "# " of the line that starts with head
// and of the commented lines that follow it, up to the first line that is not
// part of the comment block.
func uncommentBlock(t *testing.T, text, head string) string {
	t.Helper()
	lines := strings.Split(text, "\n")
	start := -1
	for i, l := range lines {
		if l == head {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("the example has no line %q", head)
	}
	for i := start; i < len(lines) && strings.HasPrefix(lines[i], "#"); i++ {
		lines[i] = strings.TrimPrefix(strings.TrimPrefix(lines[i], "#"), " ")
	}
	return strings.Join(lines, "\n")
}

// The redact block of the example is commented out, and the documentation and the
// comment promise what its two patterns do. Uncommented, it must load, pass
// the engine, compile as redaction patterns and behave as documented.
func TestExampleRedactBlockIsValidWhenUncommented(t *testing.T) {
	text := uncommentBlock(t, string(config.Example()), "# redact:")
	dir := t.TempDir()
	main := filepath.Join(dir, "keepwatch.yaml")
	if err := os.WriteFile(main, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(main)
	if err != nil {
		t.Fatalf("the example with its redact block uncommented does not load: %v", err)
	}
	if len(cfg.Redact.Patterns) != 2 {
		t.Fatalf("patterns = %q, want the two of the example", cfg.Redact.Patterns)
	}
	cat, err := catalog.Base()
	if err != nil {
		t.Fatal(err)
	}
	deps := engine.Deps{Runner: fake.New(nil), FS: probestest.MemFS{}, Now: time.Now}
	if _, err := engine.Prepare(cat, cfg, deps); err != nil {
		t.Fatalf("engine.Prepare: %v", err)
	}
	red, err := redact.New(cfg.Redact.Patterns)
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}
	for in, want := range map[string]string{
		"id corp-1234 end":            "id [REDACTED] end",               // the whole match
		"cookie session=abc123; path": "cookie session=[REDACTED]; path", // only the group
		"nothing to see":              "nothing to see",
	} {
		if got := red.Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

// The exceptions block of the example is commented out, so a config written
// by `keepwatch init` and left unedited suppresses no finding. Uncommented as
// it stands it must load and pass the engine, as the redact block does.
func TestExampleExceptionsBlockIsValidWhenUncommented(t *testing.T) {
	text := uncommentBlock(t, string(config.Example()), "# exceptions:")
	dir := t.TempDir()
	main := filepath.Join(dir, "keepwatch.yaml")
	if err := os.WriteFile(main, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(main)
	if err != nil {
		t.Fatalf("the example with its exceptions block uncommented does not load: %v", err)
	}
	if len(cfg.Exceptions) != 1 {
		t.Fatalf("exceptions = %+v, want the one of the example", cfg.Exceptions)
	}
	e := cfg.Exceptions[0]
	if e.Check != "network.listeners" || e.Match != "tcp/0.0.0.0:8080" || e.Reason == "" {
		t.Errorf("exception = %+v", e)
	}
	cat, err := catalog.Base()
	if err != nil {
		t.Fatal(err)
	}
	deps := engine.Deps{Runner: fake.New(nil), FS: probestest.MemFS{}, Now: time.Now}
	if _, err := engine.Prepare(cat, cfg, deps); err != nil {
		t.Fatalf("engine.Prepare: %v", err)
	}
}

// The example as written configures no exception, so a listener that is not on
// its allowlist stays a failure under it: nothing the example holds suppresses
// it. Restoring the commented exception would turn this into an exception.
func TestLoadedExampleDoesNotSuppressAListener(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "keepwatch.yaml")
	if err := os.WriteFile(main, config.Example(), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(main)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Exceptions) != 0 {
		t.Fatalf("the loaded example holds an exception: %+v", cfg.Exceptions)
	}
	// A tcp listener on 0.0.0.0:8080, which is not on the example allowlist.
	out := func(s string) execx.Result { return execx.Result{Stdout: []byte(s), ExitCode: 0} }
	r := fake.New(nil).
		AddResult([]string{"ss", "-Hltn"}, out("LISTEN 0 5 0.0.0.0:8080 0.0.0.0:*\n")).
		AddResult([]string{"ss", "-Hlun"}, out("")).
		AddResult([]string{"ss", "-Hltnp"}, out("LISTEN 0 5 0.0.0.0:8080 0.0.0.0:* users:((\"web\",pid=1,fd=3))\n")).
		AddResult([]string{"ss", "-Hlunp"}, out(""))
	cat, err := catalog.Base()
	if err != nil {
		t.Fatal(err)
	}
	deps := engine.Deps{Runner: r, FS: probestest.MemFS{}, Now: func() time.Time { return time.Date(2026, 11, 9, 12, 0, 0, 0, time.Local) }}
	rs, err := engine.Run(context.Background(), cat, cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	var got *result.Result
	for i := range rs {
		if rs[i].CheckID == "network.listeners" {
			got = &rs[i]
		}
	}
	if got == nil {
		t.Fatal("no network.listeners result")
	}
	if got.Status != result.Fail {
		t.Fatalf("network.listeners status = %s, want fail under an exception-free example", got.Status)
	}
	var found bool
	for _, ev := range got.Evidence {
		if ev.Subject == "tcp/0.0.0.0:8080" {
			found = true
			if ev.Excepted || ev.ExceptionReason != "" {
				t.Fatalf("the listener was suppressed: %+v", ev)
			}
		}
	}
	if !found {
		t.Fatalf("the tcp/0.0.0.0:8080 subject is not a failure: %+v", got.Evidence)
	}
}
