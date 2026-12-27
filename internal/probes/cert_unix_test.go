//go:build unix

package probes_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LanNguyenSi/keepwatch/internal/execx/fake"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

// A certbot style layout on the real file system: live/ holds links into
// archive/.
func TestCertExpiryFollowsLinksIntoATrustedArchive(t *testing.T) {
	b := certTree(t)
	archive := filepath.Join(b, "archive/example/fullchain1.pem")
	if err := os.WriteFile(archive, []byte(pemCert(t, "example.test", t0.Add(days(5)))), 0o644); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(b, "live/example/fullchain.pem")
	p := certProbe(t, map[string]any{"globs": []any{filepath.Join(b, "live/*/fullchain.pem")}})
	fsys := trustedFS(t, b)

	o := execAt(p, fake.New(nil), fsys, t0)
	wantStatus(t, o, result.Fail)
	if !eq(subjects(o), []string{live}) || !strings.Contains(o.Evidence[0].Detail, ", file "+archive[:60]) {
		t.Fatalf("evidence %+v", o.Evidence)
	}

	// somebody else can write to the archive directory: the file is not read
	if err := os.Chmod(filepath.Dir(archive), 0o777); err != nil {
		t.Fatal(err)
	}
	o = execAt(p, fake.New(nil), fsys, t0)
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "writable by group or others")
	if len(o.Evidence) != 0 {
		t.Fatalf("a refused file must not produce a finding: %+v", o.Evidence)
	}
}

// With root as the only trusted owner, a tree owned by the test user is not
// trusted, unless the test runs as root.
func TestCertExpiryDefaultTrustIsRoot(t *testing.T) {
	b := certTree(t)
	archive := filepath.Join(b, "archive/example/fullchain1.pem")
	if err := os.WriteFile(archive, []byte(pemCert(t, "example.test", t0.Add(days(100)))), 0o644); err != nil {
		t.Fatal(err)
	}
	p := certProbe(t, map[string]any{"paths": []any{filepath.Join(b, "live/example/fullchain.pem")}, "globs": []any{}})
	o := execAt(p, fake.New(nil), osfsFrom(b), t0)
	if os.Getuid() == 0 {
		wantStatus(t, o, result.Pass)
		return
	}
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "owned by uid")
}

// The owner of /srv/x can repoint a link in it at any root-owned certificate,
// so a certificate reached through a link in such a directory is an error for
// that file, not a reading of the certificate the link happens to name now.
func TestCertExpiryRefusesALinkInAWritableDirectory(t *testing.T) {
	b := certTree(t)
	archive := filepath.Join(b, "archive/example/fullchain1.pem")
	if err := os.WriteFile(archive, []byte(pemCert(t, "example.test", t0.Add(days(100)))), 0o644); err != nil {
		t.Fatal(err)
	}
	user := filepath.Join(b, "srv")
	if err := os.Mkdir(user, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(user, 0o777); err != nil {
		t.Fatal(err)
	}
	link(t, archive, filepath.Join(user, "cert.pem"))
	p := certProbe(t, map[string]any{"paths": []any{filepath.Join(user, "cert.pem")}, "globs": []any{}})
	o := execAt(p, fake.New(nil), trustedFS(t, b), t0)
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "writable by group or others")
	if len(o.Evidence) != 0 {
		t.Fatalf("evidence %+v", o.Evidence)
	}
	// the certificate itself, asked for by its own path, is fine
	p = certProbe(t, map[string]any{"paths": []any{archive}, "globs": []any{}})
	wantStatus(t, execAt(p, fake.New(nil), trustedFS(t, b), t0), result.Pass)
}

// A match that is a link without a target (the certificate it named was
// removed) is not passed over, and the other certificates are still judged.
func TestCertExpiryReportsAMatchWithoutATarget(t *testing.T) {
	b := certTree(t)
	archive := filepath.Join(b, "archive/example/fullchain1.pem")
	if err := os.WriteFile(archive, []byte(pemCert(t, "example.test", t0.Add(days(5)))), 0o644); err != nil {
		t.Fatal(err)
	}
	gone := filepath.Join(b, "live/gone")
	if err := os.Mkdir(gone, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(gone, 0o755); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(gone, "fullchain.pem")
	link(t, filepath.Join(b, "archive/example/removed.pem"), dangling)
	p := certProbe(t, map[string]any{"globs": []any{filepath.Join(b, "live/*/fullchain.pem")}})

	o := execAt(p, fake.New(nil), trustedFS(t, b), t0)
	wantStatus(t, o, result.Error)
	wantSummary(t, o, dangling+" is a symbolic link without a target")
	if !eq(subjects(o), []string{filepath.Join(b, "live/example/fullchain.pem")}) {
		t.Fatalf("evidence %+v", o.Evidence)
	}
}
