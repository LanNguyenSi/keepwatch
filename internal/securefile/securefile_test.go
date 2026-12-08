package securefile

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func newDir(t *testing.T) (*Dir, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state")
	d, err := OpenDir(p, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, p
}

func foreign(fs.FileInfo) (int, error) { return os.Getuid() + 4242, nil }

func entries(t *testing.T, p string) []string {
	t.Helper()
	es, err := os.ReadDir(p)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// unixSocketPathLimit is the longest unix socket path this process can bind:
// the sun_path field of the kernel sockaddr minus one byte for the NUL.
var unixSocketPathLimit = len(syscall.RawSockaddrUnix{}.Path) - 1

// mkdirTempSuffixLen is the longest random suffix os.MkdirTemp can produce
// (the decimal form of the largest int63, 19 digits).
const mkdirTempSuffixLen = 19

// socketTempParents lists, in order, where to create the short base directory
// for the unix socket test: os.TempDir() first (it honours TMPDIR), then /tmp
// as the fallback for a temp location that is too long for a socket address.
func socketTempParents() []string {
	return []string{os.TempDir(), "/tmp"}
}

// pickSocketTempParent returns the first candidate under which the longest
// socket path the test builds, <candidate>/kw<suffix>/s/a with a suffix of
// mkdirTempSuffixLen bytes, still fits in limit bytes. The error names every
// candidate, the length its longest path would have, and the limit.
func pickSocketTempParent(candidates []string, limit int) (string, error) {
	var parts []string
	for _, c := range candidates {
		worst := filepath.Join(c, "kw"+strings.Repeat("9", mkdirTempSuffixLen), "s", "a")
		if len(worst) <= limit {
			return c, nil
		}
		parts = append(parts, fmt.Sprintf("%q would make %d bytes", c, len(worst)))
	}
	return "", fmt.Errorf("no candidate fits a unix socket path of at most %d bytes: %s",
		limit, strings.Join(parts, "; "))
}

// socketTestBaseDir creates the short base directory for the unix socket test.
// It fails the test instead of skipping it: the test guards the security
// property that a swapped-in socket is refused, and a silent skip hides lost
// coverage.
func socketTestBaseDir(t *testing.T) string {
	t.Helper()
	cands := socketTempParents()
	parent, err := pickSocketTempParent(cands, unixSocketPathLimit)
	if err != nil {
		t.Fatalf("socket base dir: %v", err)
	}
	base, err := os.MkdirTemp(parent, "kw")
	if err != nil {
		t.Fatalf("os.MkdirTemp(%q, \"kw\") (candidates %v, limit %d bytes): %v", parent, cands, unixSocketPathLimit, err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	return base
}

func TestSocketTempParentsOrder(t *testing.T) {
	t.Setenv("TMPDIR", "/kwt")
	cands := socketTempParents()
	if len(cands) != 2 || cands[0] != "/kwt" || cands[1] != "/tmp" {
		t.Fatalf("candidates %q, want TMPDIR then /tmp", cands)
	}
	got, err := pickSocketTempParent(cands, 100)
	if err != nil || got != "/kwt" {
		t.Fatalf("got %q, %v; want the TMPDIR candidate first", got, err)
	}
}

func TestPickSocketTempParent(t *testing.T) {
	const limit = 100
	// For a candidate holding no separator, the longest path is
	// "<candidate>/kw<19 digits>/s/a", so it is 26 bytes longer than the
	// candidate: len + 1 + 2 + 19 + 1 + 1 + 1 + 1.
	fit := strings.Repeat("a", limit-26) // longest path is exactly limit
	over := strings.Repeat("b", limit-25)
	t.Run("first fitting candidate wins at the boundary", func(t *testing.T) {
		got, err := pickSocketTempParent([]string{fit, "bb"}, limit)
		if err != nil || got != fit {
			t.Fatalf("got %q, %v; want the first candidate at exactly %d bytes", got, err, limit)
		}
		got, err = pickSocketTempParent([]string{"x", fit}, limit)
		if err != nil || got != "x" {
			t.Fatalf("got %q, %v; want the first candidate", got, err)
		}
	})
	t.Run("first candidate too long falls back to the second", func(t *testing.T) {
		got, err := pickSocketTempParent([]string{over, fit}, limit)
		if err != nil || got != fit {
			t.Fatalf("got %q, %v; want the second candidate", got, err)
		}
	})
	t.Run("all candidates too long returns an error naming lengths and the limit", func(t *testing.T) {
		over2 := strings.Repeat("c", limit-24) // longest path is limit+2
		got, err := pickSocketTempParent([]string{over, over2}, limit)
		if err == nil {
			t.Fatal("got nil error, want one")
		}
		if got != "" {
			t.Fatalf("got %q, want the empty string next to the error", got)
		}
		for _, want := range []string{over, over2, "101", "102", "100"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not mention %q", err, want)
			}
		}
	})
	t.Run("default environment picks the first candidate that fits", func(t *testing.T) {
		cands := socketTempParents()
		got, err := pickSocketTempParent(cands, unixSocketPathLimit)
		if err != nil {
			t.Fatalf("%v", err)
		}
		// Same worst-case measure as pickSocketTempParent: the longest path
		// built under the TMPDIR candidate is "<candidate>/kw<19 digits>/s/a".
		worst := len(filepath.Join(cands[0], "kw"+strings.Repeat("9", mkdirTempSuffixLen), "s", "a"))
		want := cands[0]
		if worst > unixSocketPathLimit {
			// A TMPDIR too long for a socket address: the /tmp fallback wins.
			want = cands[1]
		}
		if got != want {
			t.Fatalf("got %q, want %q: os.TempDir() %q needs %d bytes, limit %d",
				got, want, cands[0], worst, unixSocketPathLimit)
		}
	})
}

func TestOpenDirCreatesPrivate(t *testing.T) {
	_, p := newDir(t)
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %o, want 0700", fi.Mode().Perm())
	}
}

func TestOpenDirMissingWithoutCreate(t *testing.T) {
	_, err := OpenDir(filepath.Join(t.TempDir(), "nope"), false, nil)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("got %v, want ErrNotExist", err)
	}
}

func TestOpenDirRefusesSymlink(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	for _, create := range []bool{false, true} {
		if _, err := OpenDir(link, create, nil); !errors.Is(err, ErrUntrusted) {
			t.Fatalf("create=%v: got %v, want ErrUntrusted", create, err)
		}
	}
}

func TestOpenDirRefusesFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDir(f, false, nil); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
}

func TestOpenDirRefusesGroupOrOtherWritable(t *testing.T) {
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777, 0o720} {
		p := filepath.Join(t.TempDir(), "d")
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenDir(p, false, nil); !errors.Is(err, ErrUntrusted) {
			t.Fatalf("mode %o: got %v, want ErrUntrusted", mode, err)
		}
	}
	// Group/other read and execute are fine.
	p := filepath.Join(t.TempDir(), "ok")
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDir(p, false, nil)
	if err != nil {
		t.Fatalf("0755: %v", err)
	}
	d.Close()
}

func TestOpenDirForeignOwner(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDir(p, false, foreign); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
	// uid 0 is trusted, and so is the running user.
	for _, uid := range []int{0, os.Getuid()} {
		d, err := OpenDir(p, false, func(fs.FileInfo) (int, error) { return uid, nil })
		if err != nil {
			t.Fatalf("uid %d: %v", uid, err)
		}
		d.Close()
	}
	boom := errors.New("boom")
	if _, err := OpenDir(p, false, func(fs.FileInfo) (int, error) { return 0, boom }); !errors.Is(err, boom) {
		t.Fatalf("got %v, want the owner lookup error", err)
	}
}

func TestOpenDirSwapBetweenCheckAndOpen(t *testing.T) {
	base := t.TempDir()
	p := filepath.Join(base, "d")
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	h := defaultHooks()
	h.dirChecked = func() {
		if err := os.Rename(p, p+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := openDir(p, false, nil, h); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
}

func TestNameValidation(t *testing.T) {
	d, p := newDir(t)
	bad := []string{"", ".", "..", "a/b", "/abs", "../x", "a/../b", ".hidden", ".kwtmp-1", `a\b`, "a\x00b"}
	for _, n := range bad {
		if err := d.WriteAtomic(n, []byte("x"), 10); !errors.Is(err, ErrInvalidName) {
			t.Errorf("WriteAtomic(%q): got %v", n, err)
		}
		if _, err := d.ReadCapped(n, 10); !errors.Is(err, ErrInvalidName) {
			t.Errorf("ReadCapped(%q): got %v", n, err)
		}
		if f, _, err := d.OpenAppend(n, 10); !errors.Is(err, ErrInvalidName) {
			if f != nil {
				f.Close()
			}
			t.Errorf("OpenAppend(%q): got %v", n, err)
		}
	}
	if got := entries(t, p); len(got) != 0 {
		t.Fatalf("directory not empty after refused names: %v", got)
	}
	for _, n := range []string{"incidents.json", "a-b_c.1", "x"} {
		if err := d.WriteAtomic(n, []byte("x"), 10); err != nil {
			t.Errorf("WriteAtomic(%q): %v", n, err)
		}
	}
}

func TestWriteReadRoundTrip(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("one"), 100); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteAtomic("a", []byte("two!"), 100); err != nil {
		t.Fatal(err)
	}
	b, err := d.ReadCapped("a", 100)
	if err != nil || string(b) != "two!" {
		t.Fatalf("got %q, %v", b, err)
	}
	fi, err := os.Stat(filepath.Join(p, "a"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o, want 0600", fi.Mode().Perm())
	}
	if got := entries(t, p); len(got) != 1 {
		t.Fatalf("leftovers: %v", got)
	}
}

func TestWriteOversizeRefused(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("keep"), 100); err != nil {
		t.Fatal(err)
	}
	err := d.WriteAtomic("a", bytes.Repeat([]byte("x"), 11), 10)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
	if b, _ := os.ReadFile(filepath.Join(p, "a")); string(b) != "keep" {
		t.Fatalf("old content lost: %q", b)
	}
	// Exactly at the cap is fine.
	if err := d.WriteAtomic("b", bytes.Repeat([]byte("x"), 10), 10); err != nil {
		t.Fatal(err)
	}
	if got := entries(t, p); len(got) != 2 {
		t.Fatalf("unexpected entries: %v", got)
	}
}

// Whatever step of a write fails, the old file stays and no temporary file is
// left behind.
func TestWriteFailureKeepsOldContentAndCleansTemp(t *testing.T) {
	boom := errors.New("boom")
	steps := map[string]func(h *hooks){
		"partial write": func(h *hooks) {
			h.write = func(f *os.File, b []byte) (int, error) {
				n, _ := f.Write(b[:len(b)/2])
				return n, boom
			}
		},
		"short write": func(h *hooks) {
			h.write = func(f *os.File, b []byte) (int, error) { return f.Write(b[:1]) }
		},
		"sync":    func(h *hooks) { h.sync = func(*os.File) error { return boom } },
		"rename":  func(h *hooks) { h.rename = func(*os.Root, string, string) error { return boom } },
		"tempgen": func(h *hooks) { h.tempName = func() (string, error) { return "", boom } },
	}
	for name, inject := range steps {
		t.Run(name, func(t *testing.T) {
			d, p := newDir(t)
			if err := d.WriteAtomic("a", []byte("old content"), 100); err != nil {
				t.Fatal(err)
			}
			inject(&d.hooks)
			if err := d.WriteAtomic("a", []byte("brand new content"), 100); err == nil {
				t.Fatal("want an error")
			}
			if b, _ := os.ReadFile(filepath.Join(p, "a")); string(b) != "old content" {
				t.Fatalf("old content not preserved: %q", b)
			}
			if got := entries(t, p); len(got) != 1 {
				t.Fatalf("leftover files: %v", got)
			}
		})
	}
}

func TestSyncDirFailureReported(t *testing.T) {
	d, p := newDir(t)
	boom := errors.New("boom")
	d.hooks.syncDir = func(*os.File) error { return boom }
	if err := d.WriteAtomic("a", []byte("x"), 10); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	// The rename already happened; the file is complete and no temp remains.
	if got := entries(t, p); len(got) != 1 || got[0] != "a" {
		t.Fatalf("entries %v", got)
	}
}

func TestStaleTempDoesNotCollideWithRealNames(t *testing.T) {
	d, p := newDir(t)
	if err := os.WriteFile(filepath.Join(p, tempPrefix+"0000000000000000"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteAtomic("a", []byte("x"), 10); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadCapped(tempPrefix+"0000000000000000", 10); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("got %v", err)
	}
	// A temp name already taken makes the exclusive create fail, not overwrite.
	d.hooks.tempName = func() (string, error) { return tempPrefix + "0000000000000000", nil }
	if err := d.WriteAtomic("b", []byte("x"), 10); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("got %v, want ErrExist", err)
	}
	if b, _ := os.ReadFile(filepath.Join(p, tempPrefix+"0000000000000000")); string(b) != "stale" {
		t.Fatalf("existing temp file was touched: %q", b)
	}
}

func TestTempNamesAreDistinctAndPrefixed(t *testing.T) {
	a, _ := randomTempName()
	b, _ := randomTempName()
	if a == b || !strings.HasPrefix(a, tempPrefix) {
		t.Fatalf("%q %q", a, b)
	}
}

func TestReadMissing(t *testing.T) {
	d, _ := newDir(t)
	if _, err := d.ReadCapped("nope", 10); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("got %v, want ErrNotExist", err)
	}
}

func TestReadSymlinkedFile(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("real", []byte("secret"), 100); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(p, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadCapped("link", 100); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("ReadCapped: got %v, want ErrUntrusted", err)
	}
	if f, _, err := d.OpenAppend("link", 100); !errors.Is(err, ErrUntrusted) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("OpenAppend: got %v, want ErrUntrusted", err)
	}
	if b, _ := os.ReadFile(filepath.Join(p, "real")); string(b) != "secret" {
		t.Fatalf("target was modified: %q", b)
	}
}

// A symlink swapped in between the look at the path and the open is refused.
func TestReadSymlinkSwappedBeforeOpen(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("real", []byte("secret"), 100); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteAtomic("a", []byte("plain"), 100); err != nil {
		t.Fatal(err)
	}
	d.hooks.beforeOpen = func() {
		if err := os.Remove(filepath.Join(p, "a")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real", filepath.Join(p, "a")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.ReadCapped("a", 100); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
}

func TestReadNotRegular(t *testing.T) {
	d, p := newDir(t)
	if err := os.Mkdir(filepath.Join(p, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadCapped("sub", 100); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
}

func TestReadGroupOrOtherWritableFile(t *testing.T) {
	for _, mode := range []os.FileMode{0o660, 0o606, 0o666, 0o620} {
		d, p := newDir(t)
		fp := filepath.Join(p, "a")
		if err := os.WriteFile(fp, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(fp, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := d.ReadCapped("a", 10); !errors.Is(err, ErrUntrusted) {
			t.Fatalf("ReadCapped %o: got %v", mode, err)
		}
		if f, _, err := d.OpenAppend("a", 10); !errors.Is(err, ErrUntrusted) {
			if f != nil {
				f.Close()
			}
			t.Fatalf("OpenAppend %o: got %v", mode, err)
		}
	}
	// Group/other read is fine.
	d, p := newDir(t)
	fp := filepath.Join(p, "a")
	if err := os.WriteFile(fp, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fp, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadCapped("a", 10); err != nil {
		t.Fatalf("0644: %v", err)
	}
}

func TestReadAndAppendForeignOwner(t *testing.T) {
	d, p := newDir(t)
	if err := os.WriteFile(filepath.Join(p, "a"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.ownerOf = foreign
	if _, err := d.ReadCapped("a", 10); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("ReadCapped: got %v", err)
	}
	if f, _, err := d.OpenAppend("a", 10); !errors.Is(err, ErrUntrusted) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("OpenAppend: got %v", err)
	}
	d.ownerOf = func(fs.FileInfo) (int, error) { return 0, nil }
	if _, err := d.ReadCapped("a", 10); err != nil {
		t.Fatalf("uid 0: %v", err)
	}
}

func TestReadOversize(t *testing.T) {
	d, p := newDir(t)
	if err := os.WriteFile(filepath.Join(p, "a"), bytes.Repeat([]byte("x"), 11), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadCapped("a", 10); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
	if b, err := d.ReadCapped("a", 11); err != nil || len(b) != 11 {
		t.Fatalf("at the cap: %d bytes, %v", len(b), err)
	}
}

// A file that passes the size check and then grows is cut by the read cap.
func TestReadGrowsAfterSizeCheck(t *testing.T) {
	d, p := newDir(t)
	fp := filepath.Join(p, "a")
	if err := os.WriteFile(fp, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.hooks.afterStat = func() {
		if err := os.WriteFile(fp, bytes.Repeat([]byte("x"), 50), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b, err := d.ReadCapped("a", 20)
	if !errors.Is(err, ErrTooLarge) || b != nil {
		t.Fatalf("got %d bytes, %v", len(b), err)
	}
}

func TestOpenAppend(t *testing.T) {
	d, p := newDir(t)
	f, size, err := d.OpenAppend("audit", 100)
	if err != nil || size != 0 {
		t.Fatalf("new: size %d, %v", size, err)
	}
	if _, err := f.WriteString("line1\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	fi, err := os.Stat(filepath.Join(p, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o, want 0600", fi.Mode().Perm())
	}
	f, size, err = d.OpenAppend("audit", 100)
	if err != nil || size != 6 {
		t.Fatalf("existing: size %d, %v", size, err)
	}
	if _, err := f.WriteString("line2\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if b, _ := os.ReadFile(filepath.Join(p, "audit")); string(b) != "line1\nline2\n" {
		t.Fatalf("content %q", b)
	}
}

func TestOpenAppendOversizeExisting(t *testing.T) {
	d, p := newDir(t)
	if err := os.WriteFile(filepath.Join(p, "audit"), bytes.Repeat([]byte("x"), 11), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, _, err := d.OpenAppend("audit", 10); !errors.Is(err, ErrTooLarge) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
	f, size, err := d.OpenAppend("audit", 11)
	if err != nil || size != 11 {
		t.Fatalf("at the cap: %d, %v", size, err)
	}
	f.Close()
}

// A symlink planted after the path was seen to be absent is not stopped by the
// open (os.Root follows an in-directory link); the look after the open refuses
// it, and the target's content is untouched.
func TestOpenAppendSymlinkPlantedBeforeCreate(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("real", []byte("secret"), 100); err != nil {
		t.Fatal(err)
	}
	d.hooks.beforeOpen = func() {
		if err := os.Symlink("real", filepath.Join(p, "audit")); err != nil {
			t.Fatal(err)
		}
	}
	f, _, err := d.OpenAppend("audit", 100)
	if f != nil {
		f.Close()
	}
	if !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
	if b, _ := os.ReadFile(filepath.Join(p, "real")); string(b) != "secret" {
		t.Fatalf("target was modified: %q", b)
	}
}

func TestOpenDirPathForms(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link + "/", link + "/.", link + "//"} {
		if d, err := OpenDir(p, false, nil); !errors.Is(err, ErrUntrusted) {
			if d != nil {
				d.Close()
			}
			t.Errorf("%q: got %v, want ErrUntrusted", p, err)
		}
	}
	for _, p := range []string{"rel/dir", "", ".", "/", "//", "/."} {
		for _, create := range []bool{false, true} {
			if d, err := OpenDir(p, create, nil); err == nil {
				d.Close()
				t.Errorf("%q create=%v: accepted", p, create)
			}
		}
	}
	// A messy but real path is cleaned and stored cleaned.
	d, err := OpenDir(real+"/./", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if d.Path() != real {
		t.Fatalf("Path() = %q, want %q", d.Path(), real)
	}
}

func withTimeout(t *testing.T, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatalf("%s blocked", what)
		return nil
	}
}

func TestFIFOAndDirectoryEntries(t *testing.T) {
	d, p := newDir(t)
	if err := syscall.Mkfifo(filepath.Join(p, "fifo"), 0o600); err != nil {
		t.Skip(err)
	}
	if err := os.Mkdir(filepath.Join(p, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	opened := false
	d.hooks.beforeOpen = func() { opened = true }
	defer func() {
		if opened {
			t.Error("an existing non-regular entry was opened, not refused at the first look")
		}
	}()
	for _, n := range []string{"fifo", "sub"} {
		err := withTimeout(t, "OpenAppend "+n, func() error {
			f, _, err := d.OpenAppend(n, 100)
			if f != nil {
				f.Close()
			}
			return err
		})
		if !errors.Is(err, ErrUntrusted) {
			t.Errorf("OpenAppend %s: got %v, want ErrUntrusted", n, err)
		}
		err = withTimeout(t, "ReadCapped "+n, func() error { _, err := d.ReadCapped(n, 100); return err })
		if !errors.Is(err, ErrUntrusted) {
			t.Errorf("ReadCapped %s: got %v, want ErrUntrusted", n, err)
		}
	}
}

// A FIFO swapped in after the first look must not block the open, whatever
// the access mode: the write-only open fails, the read-only and the
// read-write opens succeed and the regular-file check rejects the file.
func TestFIFOSwappedBeforeOpen(t *testing.T) {
	for _, op := range []string{"read", "append", "append-readable"} {
		t.Run(op, func(t *testing.T) {
			d, p := newDir(t)
			if err := d.WriteAtomic("a", []byte("x"), 10); err != nil {
				t.Fatal(err)
			}
			d.hooks.beforeOpen = func() {
				fp := filepath.Join(p, "a")
				if err := os.Remove(fp); err != nil {
					t.Error(err)
					return
				}
				if err := syscall.Mkfifo(fp, 0o600); err != nil {
					t.Error(err)
				}
			}
			err := withTimeout(t, op, func() error {
				if op == "read" {
					_, err := d.ReadCapped("a", 10)
					return err
				}
				open := d.OpenAppend
				if op == "append-readable" {
					open = d.OpenAppendReadable
				}
				f, _, err := open("a", 10)
				if f != nil {
					f.Close()
				}
				return err
			})
			if !errors.Is(err, ErrUntrusted) {
				t.Fatalf("got %v, want ErrUntrusted", err)
			}
		})
	}
}

// A reader racing atomic replaces sees one complete version and never a trust
// error.
func TestConcurrentReplaceAndRead(t *testing.T) {
	d, _ := newDir(t)
	versions := map[string]bool{}
	var vs [3][]byte
	for i := range vs {
		vs[i] = bytes.Repeat([]byte{byte('a' + i)}, 4096)
		versions[string(vs[i])] = true
	}
	if err := d.WriteAtomic("a", vs[0], 1<<20); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stop.Load(); i++ {
			if err := d.WriteAtomic("a", vs[i%3], 1<<20); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	var reads, changed int
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		b, err := d.ReadCapped("a", 1<<20)
		switch {
		case errors.Is(err, ErrUntrusted):
			t.Fatalf("benign replace reported as untrusted: %v", err)
		case errors.Is(err, ErrChanged):
			changed++
		case err != nil:
			t.Fatal(err)
		case !versions[string(b)]:
			t.Fatalf("incomplete or mixed read of %d bytes", len(b))
		default:
			reads++
		}
	}
	stop.Store(true)
	wg.Wait()
	t.Logf("%d reads, %d ErrChanged", reads, changed)
	if reads == 0 {
		t.Fatal("no read succeeded")
	}
}

func replaceFile(t *testing.T, p, name, content string) {
	t.Helper()
	tmp := filepath.Join(p, "swap-"+name)
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(p, name)); err != nil {
		t.Fatal(err)
	}
}

// A file replaced once while it is being opened is read on the next attempt.
func TestReplacedOnceIsRetried(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("old"), 10); err != nil {
		t.Fatal(err)
	}
	n := 0
	d.hooks.afterOpen = func() {
		if n++; n == 1 {
			replaceFile(t, p, "a", "new")
		}
	}
	b, err := d.ReadCapped("a", 10)
	if err != nil || string(b) != "new" {
		t.Fatalf("got %q, %v", b, err)
	}
}

// A file replaced on every attempt yields ErrChanged, which is not a trust
// error.
func TestReplacedEveryTimeIsErrChanged(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("old"), 10); err != nil {
		t.Fatal(err)
	}
	n := 0
	d.hooks.afterOpen = func() { n++; replaceFile(t, p, "a", "new") }
	_, err := d.ReadCapped("a", 10)
	if !errors.Is(err, ErrChanged) || errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrChanged only", err)
	}
	if n != openAttempts {
		t.Fatalf("%d attempts, want %d", n, openAttempts)
	}
}

func TestMaxSizeBounds(t *testing.T) {
	d, p := newDir(t)
	if err := os.WriteFile(filepath.Join(p, "a"), []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, m := range []int64{-1, math.MinInt64, math.MaxInt64} {
		if err := d.WriteAtomic("w", []byte("x"), m); !errors.Is(err, ErrInvalidSize) {
			t.Errorf("WriteAtomic %d: %v", m, err)
		}
		if _, err := d.ReadCapped("a", m); !errors.Is(err, ErrInvalidSize) {
			t.Errorf("ReadCapped %d: %v", m, err)
		}
		if f, _, err := d.OpenAppend("new", m); !errors.Is(err, ErrInvalidSize) {
			if f != nil {
				f.Close()
			}
			t.Errorf("OpenAppend %d: %v", m, err)
		}
	}
	if got := entries(t, p); len(got) != 1 {
		t.Fatalf("entries after refused sizes: %v", got)
	}
	// 0 and MaxInt64-1 are valid.
	if err := d.WriteAtomic("z", nil, 0); err != nil {
		t.Errorf("WriteAtomic cap 0: %v", err)
	}
	if b, err := d.ReadCapped("a", math.MaxInt64-1); err != nil || string(b) != "12345" {
		t.Errorf("ReadCapped big cap: %q, %v", b, err)
	}
}

func TestOpenAppendCreatedFileCleanup(t *testing.T) {
	d, p := newDir(t)
	// A created file that fails the owner check is removed again.
	d.ownerOf = foreign
	if f, _, err := d.OpenAppend("audit", 10); !errors.Is(err, ErrUntrusted) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
	if got := entries(t, p); len(got) != 0 {
		t.Fatalf("created file left behind: %v", got)
	}
	// An existing file that fails the check is kept.
	if err := os.WriteFile(filepath.Join(p, "old"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, _, err := d.OpenAppend("old", 10); !errors.Is(err, ErrUntrusted) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("got %v", err)
	}
	if got := entries(t, p); len(got) != 1 {
		t.Fatalf("existing file removed: %v", got)
	}
}

func TestOpenAppendSyncsDirAfterCreate(t *testing.T) {
	d, _ := newDir(t)
	synced := 0
	d.hooks.syncDir = func(f *os.File) error { synced++; return f.Sync() }
	f, _, err := d.OpenAppend("audit", 10)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if synced != 1 {
		t.Fatalf("dir synced %d times after create, want 1", synced)
	}
	f, _, err = d.OpenAppend("audit", 10)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if synced != 1 {
		t.Fatalf("dir synced for an existing file")
	}
	d.hooks.syncDir = func(*os.File) error { return errors.New("boom") }
	if f, _, err := d.OpenAppend("audit2", 10); err == nil {
		f.Close()
		t.Fatal("want the sync error")
	}
}

// A link that leaves the directory, planted after the first look, is a trust
// failure.
func TestEscapingLinkPlantedBeforeOpen(t *testing.T) {
	d, p := newDir(t)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("o"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteAtomic("a", []byte("x"), 10); err != nil {
		t.Fatal(err)
	}
	d.hooks.beforeOpen = func() {
		_ = os.Remove(filepath.Join(p, "a"))
		_ = os.Symlink(outside, filepath.Join(p, "a"))
	}
	if _, err := d.ReadCapped("a", 10); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
}

func TestTempPrefixExported(t *testing.T) {
	if TempPrefix != tempPrefix || !strings.HasPrefix(TempPrefix, ".") {
		t.Fatalf("TempPrefix %q", TempPrefix)
	}
}

// A file someone else created after the first look is never removed by the
// cleanup of a failed check, even though this call asked to create it.
func TestForeignCreatedFileIsKept(t *testing.T) {
	d, p := newDir(t)
	fp := filepath.Join(p, "audit")
	n := 0
	d.hooks.beforeOpen = func() {
		if n++; n == 1 {
			if err := os.WriteFile(fp, []byte("theirs"), 0o666); err != nil {
				t.Error(err)
			}
			if err := os.Chmod(fp, 0o666); err != nil {
				t.Error(err)
			}
		}
	}
	f, _, err := d.OpenAppend("audit", 100)
	if f != nil {
		f.Close()
	}
	if !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
	if b, rerr := os.ReadFile(fp); rerr != nil || string(b) != "theirs" {
		t.Fatalf("their file was removed or changed: %q, %v", b, rerr)
	}
}

// A dangling link planted after the first look does not make the create go
// through it.
func TestDanglingLinkNotCreatedThrough(t *testing.T) {
	d, p := newDir(t)
	d.hooks.beforeOpen = func() {
		_ = os.Symlink("victim", filepath.Join(p, "audit"))
	}
	f, _, err := d.OpenAppend("audit", 100)
	if f != nil {
		f.Close()
	}
	if !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
	if _, serr := os.Lstat(filepath.Join(p, "victim")); !errors.Is(serr, fs.ErrNotExist) {
		t.Fatalf("link target was created: %v", serr)
	}
}

// A file created by this call and replaced before the cleanup keeps the
// replacement.
func TestCreatedFileReplacedBeforeCleanupIsKept(t *testing.T) {
	d, p := newDir(t)
	d.ownerOf = foreign
	d.hooks.afterOpen = func() { replaceFile(t, p, "audit", "replacement") }
	f, _, err := d.OpenAppend("audit", 100)
	if f != nil {
		f.Close()
	}
	if !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
	if b, rerr := os.ReadFile(filepath.Join(p, "audit")); rerr != nil || string(b) != "replacement" {
		t.Fatalf("replacement removed: %q, %v", b, rerr)
	}
}

// A link to itself planted after the first look is a trust failure.
func TestSelfLinkPlantedBeforeOpen(t *testing.T) {
	for _, op := range []string{"read", "append"} {
		t.Run(op, func(t *testing.T) {
			d, p := newDir(t)
			if err := d.WriteAtomic("a", []byte("x"), 10); err != nil {
				t.Fatal(err)
			}
			d.hooks.beforeOpen = func() {
				_ = os.Remove(filepath.Join(p, "a"))
				_ = os.Symlink("a", filepath.Join(p, "a"))
			}
			var err error
			if op == "read" {
				_, err = d.ReadCapped("a", 10)
			} else {
				var f *os.File
				f, _, err = d.OpenAppend("a", 10)
				if f != nil {
					f.Close()
				}
			}
			if !errors.Is(err, ErrUntrusted) {
				t.Fatalf("got %v, want ErrUntrusted", err)
			}
		})
	}
}

func TestOpenAppendRetriedAfterReplaceOrRemoval(t *testing.T) {
	t.Run("replace", func(t *testing.T) {
		d, p := newDir(t)
		if err := os.WriteFile(filepath.Join(p, "audit"), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		n := 0
		d.hooks.afterOpen = func() {
			if n++; n == 1 {
				replaceFile(t, p, "audit", "newer!")
			}
		}
		f, size, err := d.OpenAppend("audit", 100)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		if size != 6 || n != 2 {
			t.Fatalf("size %d after %d attempts, want 6 after 2", size, n)
		}
	})
	t.Run("removal", func(t *testing.T) {
		d, p := newDir(t)
		if err := os.WriteFile(filepath.Join(p, "audit"), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		n := 0
		d.hooks.afterOpen = func() {
			if n++; n == 1 {
				_ = os.Remove(filepath.Join(p, "audit"))
			}
		}
		f, size, err := d.OpenAppend("audit", 100)
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		if size != 0 || n != 2 {
			t.Fatalf("size %d after %d attempts, want 0 after 2", size, n)
		}
		if _, serr := os.Stat(filepath.Join(p, "audit")); serr != nil {
			t.Fatal(serr)
		}
	})
}

// An existing file swapped for a dangling link after the first look is not
// opened through: the link target is not created.
func TestExistingSwappedForDanglingLink(t *testing.T) {
	d, p := newDir(t)
	if err := os.WriteFile(filepath.Join(p, "audit"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.hooks.beforeOpen = func() {
		_ = os.Remove(filepath.Join(p, "audit"))
		_ = os.Symlink("victim", filepath.Join(p, "audit"))
	}
	f, _, err := d.OpenAppend("audit", 100)
	if f != nil {
		f.Close()
	}
	if !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
	if _, serr := os.Lstat(filepath.Join(p, "victim")); !errors.Is(serr, fs.ErrNotExist) {
		t.Fatalf("link target was created: %v", serr)
	}
}

// An existing file renamed away after the first look is created anew,
// exclusively, with one directory flush.
func TestExistingRenamedAwayIsCreated(t *testing.T) {
	d, p := newDir(t)
	if err := os.WriteFile(filepath.Join(p, "audit"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	n := 0
	d.hooks.beforeOpen = func() {
		if n++; n == 1 {
			_ = os.Rename(filepath.Join(p, "audit"), filepath.Join(p, "moved"))
		}
	}
	synced := 0
	d.hooks.syncDir = func(f *os.File) error { synced++; return f.Sync() }
	f, size, err := d.OpenAppend("audit", 100)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if size != 0 || synced != 1 {
		t.Fatalf("size %d, %d flushes; want 0 and 1", size, synced)
	}
}

// A directory swapped in after the first look is refused when appending.
func TestDirectorySwappedBeforeAppend(t *testing.T) {
	d, p := newDir(t)
	if err := os.WriteFile(filepath.Join(p, "audit"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.hooks.beforeOpen = func() {
		_ = os.Remove(filepath.Join(p, "audit"))
		_ = os.Mkdir(filepath.Join(p, "audit"), 0o700)
	}
	f, _, err := d.OpenAppend("audit", 100)
	if f != nil {
		f.Close()
	}
	if !errors.Is(err, ErrUntrusted) {
		t.Fatalf("got %v, want ErrUntrusted", err)
	}
}

// A trusted file that appears between the look and the exclusive create is
// taken as it is, with its size, and no directory flush.
func TestFileAppearsBeforeExclusiveCreate(t *testing.T) {
	d, p := newDir(t)
	n := 0
	d.hooks.beforeOpen = func() {
		if n++; n == 1 {
			_ = os.WriteFile(filepath.Join(p, "audit"), []byte("theirs"), 0o600)
		}
	}
	synced := 0
	d.hooks.syncDir = func(f *os.File) error { synced++; return f.Sync() }
	f, size, err := d.OpenAppend("audit", 100)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if size != 6 || synced != 0 {
		t.Fatalf("size %d, %d flushes; want 6 and 0", size, synced)
	}
}

// A unix socket swapped in after the first look is refused for read and
// append (opening it fails with a different errno per platform).
func TestSocketSwappedBeforeOpen(t *testing.T) {
	for _, op := range []string{"read", "append"} {
		t.Run(op, func(t *testing.T) {
			// A unix socket path is limited to about 100 bytes and the test
			// name would make t.TempDir() too long, so use a short base
			// directory under the test temp location instead.
			base := socketTestBaseDir(t)
			p := filepath.Join(base, "s")
			d, err := OpenDir(p, true, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { d.Close() })
			if err := d.WriteAtomic("a", []byte("x"), 10); err != nil {
				t.Fatal(err)
			}
			var l net.Listener
			d.hooks.beforeOpen = func() {
				_ = os.Remove(filepath.Join(p, "a"))
				var err error
				l, err = net.Listen("unix", filepath.Join(p, "a"))
				if err != nil {
					t.Error(err)
				}
			}
			defer func() {
				if l != nil {
					l.Close()
				}
			}()
			if op == "read" {
				_, err = d.ReadCapped("a", 10)
			} else {
				var f *os.File
				f, _, err = d.OpenAppend("a", 10)
				if f != nil {
					f.Close()
				}
			}
			if !errors.Is(err, ErrUntrusted) {
				t.Fatalf("got %v, want ErrUntrusted", err)
			}
		})
	}
}

func TestLinkAndRemove(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("content"), 100); err != nil {
		t.Fatal(err)
	}
	synced := 0
	d.hooks.syncDir = func(f *os.File) error { synced++; return f.Sync() }
	if err := d.Link("a", "b"); err != nil {
		t.Fatalf("Link: %v", err)
	}
	if synced != 1 {
		t.Fatalf("dir synced %d times after the link, want 1", synced)
	}
	ai, err := os.Stat(filepath.Join(p, "a"))
	if err != nil {
		t.Fatal(err)
	}
	bi, err := os.Stat(filepath.Join(p, "b"))
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(ai, bi) {
		t.Fatal("b is not a hard link of a")
	}
	if got := entries(t, p); len(got) != 2 {
		t.Fatalf("entries %v, want a and b", got)
	}
	if err := d.Remove("b"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if got := entries(t, p); len(got) != 1 || got[0] != "a" {
		t.Fatalf("entries %v after Remove, want only a", got)
	}
	if b, err := d.ReadCapped("a", 100); err != nil || string(b) != "content" {
		t.Fatalf("a after Remove of its link: %q %v", b, err)
	}
	err = d.Remove("b")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Remove of a missing name: %v, want fs.ErrNotExist", err)
	}
}

// The size of the file does not matter to Link: an oversized file can be
// kept.
func TestLinkIgnoresSize(t *testing.T) {
	d, p := newDir(t)
	if err := os.WriteFile(filepath.Join(p, "big"), bytes.Repeat([]byte("x"), 1000), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Link("big", "copy"); err != nil {
		t.Fatalf("Link: %v", err)
	}
}

func TestLinkAndRemoveNameValidation(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("x"), 10); err != nil {
		t.Fatal(err)
	}
	bad := []string{"", ".", "..", "a/b", "/abs", "../x", ".hidden", ".kwtmp-1", `a\b`, "a\x00b"}
	for _, n := range bad {
		if err := d.Link("a", n); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Link(a, %q): got %v", n, err)
		}
		if err := d.Link(n, "c"); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Link(%q, c): got %v", n, err)
		}
		if err := d.Remove(n); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Remove(%q): got %v", n, err)
		}
	}
	if got := entries(t, p); len(got) != 1 || got[0] != "a" {
		t.Fatalf("directory changed by refused names: %v", got)
	}
}

// Remove validates its name before it acts: a file outside the directory
// that a path component would reach stays.
func TestRemoveDoesNotReachOutside(t *testing.T) {
	d, p := newDir(t)
	outside := filepath.Join(filepath.Dir(p), "outside")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.Remove("../outside"); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("Remove: %v, want ErrInvalidName", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("the file outside the directory is gone: %v", err)
	}
}

func TestLinkRefusesSymlinkOldname(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("real", []byte("x"), 10); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(p, "ln")); err != nil {
		t.Fatal(err)
	}
	if err := d.Link("ln", "copy"); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("Link of a symlink: %v, want ErrUntrusted", err)
	}
	if _, err := os.Lstat(filepath.Join(p, "copy")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a copy was made of the symlink: %v", err)
	}
}

func TestLinkRefusesUntrustedOldname(t *testing.T) {
	d, p := newDir(t)
	if err := os.WriteFile(filepath.Join(p, "a"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.ownerOf = foreign
	if err := d.Link("a", "copy"); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("foreign owner: %v, want ErrUntrusted", err)
	}
	d.ownerOf = DefaultOwnerOf
	if err := os.Chmod(filepath.Join(p, "a"), 0o620); err != nil {
		t.Fatal(err)
	}
	if err := d.Link("a", "copy"); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("group writable: %v, want ErrUntrusted", err)
	}
	if err := os.Chmod(filepath.Join(p, "a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(p, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.Link("sub", "copy"); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("directory: %v, want ErrUntrusted", err)
	}
	if err := d.Link("missing", "copy"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v, want fs.ErrNotExist", err)
	}
	if got := entries(t, p); len(got) != 2 {
		t.Fatalf("entries %v, want only a and sub", got)
	}
}

// newname that exists is never replaced, whatever it is.
func TestLinkRefusesExistingNewname(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("new"), 10); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteAtomic("b", []byte("old"), 10); err != nil {
		t.Fatal(err)
	}
	if err := d.Link("a", "b"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("Link onto a file: %v, want fs.ErrExist", err)
	}
	if got, _ := os.ReadFile(filepath.Join(p, "b")); string(got) != "old" {
		t.Fatalf("b is %q, want it untouched", got)
	}
	if err := os.Symlink("nowhere", filepath.Join(p, "dangling")); err != nil {
		t.Fatal(err)
	}
	if err := d.Link("a", "dangling"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("Link onto a dangling symlink: %v, want fs.ErrExist", err)
	}
	if _, err := os.Stat(filepath.Join(p, "nowhere")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the symlink was followed: %v", err)
	}
	if err := d.Link("a", "a"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("Link onto itself: %v, want fs.ErrExist", err)
	}
}

// The directory handle decides, not the path: after the path is swapped for
// another directory, Link and Remove act in the directory that was opened.
func TestLinkAndRemoveUseTheHeldDirectory(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("held"), 10); err != nil {
		t.Fatal(err)
	}
	if err := d.WriteAtomic("old-copy", []byte("held"), 10); err != nil {
		t.Fatal(err)
	}
	moved := p + "-moved"
	if err := os.Rename(p, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"a", "old-copy"} {
		if err := os.WriteFile(filepath.Join(p, n), []byte("decoy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Remove("old-copy"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	// The directory that is flushed is the held one, not the one at the path.
	flushed := 0
	d.hooks.syncDir = func(f *os.File) error {
		flushed++
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		held, err := os.Stat(moved)
		if err != nil {
			return err
		}
		if !os.SameFile(fi, held) {
			return errors.New("flushed a directory other than the held one")
		}
		return f.Sync()
	}
	if err := d.Link("a", "copy"); err != nil {
		t.Fatalf("Link: %v", err)
	}
	if flushed != 1 {
		t.Fatalf("directory flushed %d times, want 1", flushed)
	}
	if got := entries(t, moved); len(got) != 2 {
		t.Fatalf("held directory has %v, want a and copy", got)
	}
	if b, err := os.ReadFile(filepath.Join(moved, "copy")); err != nil || string(b) != "held" {
		t.Fatalf("copy in the held directory: %q %v", b, err)
	}
	got := entries(t, p)
	if len(got) != 2 {
		t.Fatalf("decoy directory has %v, want it unchanged", got)
	}
	for _, n := range []string{"a", "old-copy"} {
		if b, err := os.ReadFile(filepath.Join(p, n)); err != nil || string(b) != "decoy" {
			t.Fatalf("decoy %s: %q %v, want untouched", n, b, err)
		}
	}
}

// oldname swapped for another file between the check and the link: the new
// link is removed again and the swap is reported.
func TestLinkOldnameSwappedBeforeLink(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("checked"), 100); err != nil {
		t.Fatal(err)
	}
	d.hooks.beforeLink = func() {
		if err := os.Rename(filepath.Join(p, "a"), filepath.Join(p, "kept")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "a"), []byte("swapped"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Link("a", "copy"); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("Link: %v, want ErrUntrusted", err)
	}
	if _, err := os.Lstat(filepath.Join(p, "copy")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the copy of the swapped file stayed: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(p, "a")); string(b) != "swapped" {
		t.Fatalf("a is %q, want the swapped file untouched", b)
	}
}

func TestLinkSyncFailureReported(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("x"), 10); err != nil {
		t.Fatal(err)
	}
	d.hooks.syncDir = func(*os.File) error { return errors.New("boom") }
	if err := d.Link("a", "copy"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("Link: %v, want the flush error", err)
	}
	if _, err := os.Lstat(filepath.Join(p, "copy")); err != nil {
		t.Fatalf("the link must be in place after a flush error: %v", err)
	}
}

// oldname unlinked and created again between the check and the link: on
// Linux the new file would get the inode number of the old one if the checked
// file were no longer open, and the comparison after the link would accept
// it. The file stays open across the link, so the swap is seen.
func TestLinkOldnameRecreatedBeforeLink(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("checked"), 100); err != nil {
		t.Fatal(err)
	}
	d.hooks.beforeLink = func() {
		if err := os.Remove(filepath.Join(p, "a")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "a"), []byte("swapped"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.Link("a", "copy"); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("Link: %v, want ErrUntrusted", err)
	}
	if _, err := os.Lstat(filepath.Join(p, "copy")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a copy of the recreated file stayed: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(p, "a")); string(b) != "swapped" {
		t.Fatalf("a is %q, want the recreated file untouched", b)
	}
}

// newname gone right after the link: the look at it fails, and that error is
// returned as it is, not as a swap of oldname.
func TestLinkNewnameVanishesAfterLink(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("x"), 10); err != nil {
		t.Fatal(err)
	}
	d.hooks.afterLink = func() {
		if err := os.Remove(filepath.Join(p, "copy")); err != nil {
			t.Fatal(err)
		}
	}
	err := d.Link("a", "copy")
	if !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrUntrusted) {
		t.Fatalf("Link: %v, want fs.ErrNotExist and not ErrUntrusted", err)
	}
}

// moveAway renames the held directory away and puts a directory of decoys with
// the given names at its path, so that a method that addressed the path (not
// the held directory) would act on the decoys. It returns the new place of
// the held directory.
func moveAway(t *testing.T, p string, decoys ...string) string {
	t.Helper()
	moved := p + "-moved"
	if err := os.Rename(p, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range decoys {
		if err := os.WriteFile(filepath.Join(p, n), []byte("decoy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return moved
}

func TestOpenSelfListsInChunksAndStopsAtABound(t *testing.T) {
	d, p := newDir(t)
	const total = 25
	want := map[string]bool{}
	for i := 0; i < total; i++ {
		n := "f" + string(rune('a'+i))
		if err := os.WriteFile(filepath.Join(p, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		want[n] = true
	}
	// A dot-name and a directory are entries too.
	for _, n := range []string{".stray"} {
		if err := os.WriteFile(filepath.Join(p, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		want[n] = true
	}
	if err := os.Mkdir(filepath.Join(p, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	want["sub"] = true

	f, err := d.OpenSelf()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got := map[string]bool{}
	chunks := 0
	for {
		ents, err := f.ReadDir(7)
		if len(ents) > 7 {
			t.Fatalf("a chunk of %d entries, want at most 7", len(ents))
		}
		if len(ents) > 0 {
			chunks++
		}
		for _, e := range ents {
			if got[e.Name()] {
				t.Fatalf("%s listed twice", e.Name())
			}
			got[e.Name()] = true
		}
		if err != nil {
			break
		}
	}
	if chunks < 4 || len(got) != len(want) {
		t.Fatalf("%d chunks, %d entries; want at least 4 chunks and %d entries", chunks, len(got), len(want))
	}
	for n := range want {
		if !got[n] {
			t.Errorf("%s not listed", n)
		}
	}
	// The bound is the caller's: reading one chunk leaves the rest unread.
	g, err := d.OpenSelf()
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if ents, err := g.ReadDir(3); err != nil || len(ents) != 3 {
		t.Fatalf("first chunk: %d entries, %v; want 3", len(ents), err)
	}
}

func TestOpenSelfListsTheHeldDirectory(t *testing.T) {
	d, p := newDir(t)
	if err := os.WriteFile(filepath.Join(p, "held"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	moveAway(t, p, "decoy1", "decoy2", "decoy3")
	f, err := d.OpenSelf()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil || len(names) != 1 || names[0] != "held" {
		t.Fatalf("listed %v, %v; want the held directory's one entry", names, err)
	}
}

func TestLstat(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("x"), 10); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, ".stray"), []byte("xy"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a", filepath.Join(p, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(p, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		kind fs.FileMode
		perm fs.FileMode
	}{
		{"a", 0, 0o600},
		{".stray", 0, 0o640},
		{"link", fs.ModeSymlink, 0},
		{"sub", fs.ModeDir, 0o700},
	}
	for _, c := range cases {
		fi, err := d.Lstat(c.name)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if fi.Mode().Type() != c.kind {
			t.Errorf("%s: type %s, want %s", c.name, fi.Mode().Type(), c.kind)
		}
		if c.kind == 0 && fi.Mode().Perm() != c.perm {
			t.Errorf("%s: mode %o, want %o", c.name, fi.Mode().Perm(), c.perm)
		}
	}
	// A missing name is ErrNotExist.
	if _, err := d.Lstat("nope"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v, want ErrNotExist", err)
	}
	// A dangling link is reported as a link, not as missing.
	if err := os.Symlink("gone", filepath.Join(p, "dangling")); err != nil {
		t.Fatal(err)
	}
	if fi, err := d.Lstat("dangling"); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("dangling: %v %v, want a link", fi, err)
	}
}

func TestLstatAndRemoveAllNameRule(t *testing.T) {
	d, p := newDir(t)
	if err := os.WriteFile(filepath.Join(p, ".stray"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, `a\b`), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(p, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "sub", "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"", ".", "..", "a/b", "sub/x", "../state", "/abs", "a\x00b", "sub/"} {
		if _, err := d.Lstat(n); !errors.Is(err, ErrInvalidName) {
			t.Errorf("Lstat(%q): %v, want ErrInvalidName", n, err)
		}
		if err := d.RemoveAll(n); !errors.Is(err, ErrInvalidName) {
			t.Errorf("RemoveAll(%q): %v, want ErrInvalidName", n, err)
		}
	}
	if got := entries(t, p); len(got) != 3 {
		t.Fatalf("a refused name removed something: %v", got)
	}
	if _, err := os.Stat(filepath.Join(p, "sub", "x")); err != nil {
		t.Fatalf("sub/x: %v", err)
	}
	// Accepted: a dot-name, a name with a backslash, a name that only starts
	// with dots.
	if err := os.WriteFile(filepath.Join(p, "..x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{".stray", `a\b`, "..x"} {
		if _, err := d.Lstat(n); err != nil {
			t.Errorf("Lstat(%q): %v", n, err)
		}
		if err := d.RemoveAll(n); err != nil {
			t.Errorf("RemoveAll(%q): %v", n, err)
		}
		if _, err := os.Lstat(filepath.Join(p, n)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%q still there: %v", n, err)
		}
	}
}

func TestRemoveAll(t *testing.T) {
	d, p := newDir(t)
	outside := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(n string) {
		if err := os.WriteFile(filepath.Join(p, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("file")
	if err := os.Mkdir(filepath.Join(p, "empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p, "full", "deeper"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"full/a", "full/deeper/b"} {
		write(n)
	}
	if err := os.Symlink(outside, filepath.Join(p, "link")); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"file", "empty", "full", "link"} {
		if err := d.RemoveAll(n); err != nil {
			t.Errorf("RemoveAll(%s): %v", n, err)
		}
		if _, err := os.Lstat(filepath.Join(p, n)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s still there: %v", n, err)
		}
	}
	// The link itself went, not its target.
	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep" {
		t.Fatalf("the link's target: %q %v, want it kept", b, err)
	}
	// A missing entry is success, as is a repeated call.
	for i := 0; i < 2; i++ {
		if err := d.RemoveAll("file"); err != nil {
			t.Fatalf("RemoveAll of a missing entry: %v", err)
		}
	}
}

func TestRemoveAllDoesNotFollowADirectoryLink(t *testing.T) {
	d, p := newDir(t)
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "inside"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(p, "dirlink")); err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveAll("dirlink"); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(other, "inside")); err != nil || string(b) != "keep" {
		t.Fatalf("the linked directory's content: %q %v, want it kept", b, err)
	}
}

func TestLstatAndRemoveAllUseTheHeldDirectory(t *testing.T) {
	d, p := newDir(t)
	for _, n := range []string{"a", ".stray"} {
		if err := os.WriteFile(filepath.Join(p, n), []byte("held"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	moved := moveAway(t, p, "a", ".stray", "only-in-decoys")
	// Lstat sees the held directory's file: its size is that of "held".
	if fi, err := d.Lstat("a"); err != nil || fi.Size() != int64(len("held")) {
		t.Fatalf("Lstat(a): %v %v, want the held file (4 bytes, the decoy has 5)", fi, err)
	}
	if _, err := d.Lstat("only-in-decoys"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Lstat of a name only the decoy directory has: %v, want ErrNotExist", err)
	}
	if err := d.RemoveAll("a"); err != nil {
		t.Fatal(err)
	}
	if err := d.RemoveAll(".stray"); err != nil {
		t.Fatal(err)
	}
	if got := entries(t, moved); len(got) != 0 {
		t.Fatalf("held directory has %v, want it emptied", got)
	}
	if got := entries(t, p); len(got) != 3 {
		t.Fatalf("decoy directory has %v, want it unchanged", got)
	}
	// A removal of a name that exists only in the decoy directory is a no-op.
	if err := d.RemoveAll("only-in-decoys"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(p, "only-in-decoys")); err != nil {
		t.Fatalf("the decoy file was removed: %v", err)
	}
}

func TestReadCappedInfo(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("hello"), 100); err != nil {
		t.Fatal(err)
	}
	b, fi, err := d.ReadCappedInfo("a", 100)
	if err != nil || string(b) != "hello" {
		t.Fatalf("got %q, %v", b, err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 || fi.Size() != 5 {
		t.Fatalf("info: mode %s size %d, want a regular 0600 file of 5 bytes", fi.Mode(), fi.Size())
	}
	// A mode bit that ReadCapped tolerates is visible in the info.
	if err := os.Chmod(filepath.Join(p, "a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, fi, err = d.ReadCappedInfo("a", 100); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v, %v; want 0644 reported", fi, err)
	}
	// No info goes with an error.
	for name, call := range map[string]func() ([]byte, fs.FileInfo, error){
		"missing":      func() ([]byte, fs.FileInfo, error) { return d.ReadCappedInfo("nope", 100) },
		"too large":    func() ([]byte, fs.FileInfo, error) { return d.ReadCappedInfo("a", 3) },
		"invalid name": func() ([]byte, fs.FileInfo, error) { return d.ReadCappedInfo(".a", 100) },
		"bad max":      func() ([]byte, fs.FileInfo, error) { return d.ReadCappedInfo("a", -1) },
	} {
		b, fi, err := call()
		if err == nil || b != nil || fi != nil {
			t.Errorf("%s: got %q %v %v, want only an error", name, b, fi, err)
		}
	}
}

// A file replaced between the look and the open is described as the file that
// was opened and read.
func TestReadCappedInfoDescribesTheOpenedFile(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("old"), 100); err != nil {
		t.Fatal(err)
	}
	swapped := false
	d.hooks.beforeOpen = func() {
		if swapped {
			return
		}
		swapped = true
		if err := os.Remove(filepath.Join(p, "a")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "a"), []byte("newer content"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	b, fi, err := d.ReadCappedInfo("a", 100)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "newer content" || fi.Size() != int64(len(b)) || fi.Mode().Perm() != 0o640 {
		t.Fatalf("got %q with size %d mode %o; want the replaced file's bytes and its own info", b, fi.Size(), fi.Mode().Perm())
	}
}

func TestReadCappedInfoUsesTheHeldDirectory(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("held"), 100); err != nil {
		t.Fatal(err)
	}
	moveAway(t, p, "a")
	b, fi, err := d.ReadCappedInfo("a", 100)
	if err != nil || string(b) != "held" || fi.Size() != 4 {
		t.Fatalf("got %q %v %v, want the held directory's file", b, fi, err)
	}
}

// ReadCapped keeps its behaviour on top of ReadCappedInfo.
func TestReadCappedStillReturnsBytesOnly(t *testing.T) {
	d, _ := newDir(t)
	if err := d.WriteAtomic("a", []byte("hello"), 100); err != nil {
		t.Fatal(err)
	}
	if b, err := d.ReadCapped("a", 100); err != nil || string(b) != "hello" {
		t.Fatalf("got %q, %v", b, err)
	}
	if _, err := d.ReadCapped("a", 3); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
}

// The info is that of the file that was opened and read, not of whatever the
// name holds after the read: a file with another mode and size is renamed over
// the name once the opened file has been stat-ed.
func TestReadCappedInfoIsNotTheNameAfterTheRead(t *testing.T) {
	d, p := newDir(t)
	if err := d.WriteAtomic("a", []byte("first"), 100); err != nil {
		t.Fatal(err)
	}
	swapped := false
	d.hooks.afterStat = func() {
		if swapped {
			return
		}
		swapped = true
		repl := filepath.Join(p, "repl")
		if err := os.WriteFile(repl, []byte("a much longer replacement"), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(repl, filepath.Join(p, "a")); err != nil {
			t.Fatal(err)
		}
	}
	b, fi, err := d.ReadCappedInfo("a", 100)
	if err != nil {
		t.Fatal(err)
	}
	if !swapped {
		t.Fatal("the hook did not run")
	}
	if string(b) != "first" || fi.Size() != 5 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("got %q with size %d mode %o; want the opened file's bytes, size 5 and mode 600", b, fi.Size(), fi.Mode().Perm())
	}
}
