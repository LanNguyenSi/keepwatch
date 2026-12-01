package install

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/LanNguyenSi/keepwatch/internal/audit"
	"github.com/LanNguyenSi/keepwatch/internal/incident"
	"github.com/LanNguyenSi/keepwatch/internal/lockfile"
	"github.com/LanNguyenSi/keepwatch/internal/requests"
	"github.com/LanNguyenSi/keepwatch/internal/securefile"
	"github.com/LanNguyenSi/keepwatch/internal/watch"
)

// The two names purge cannot take from an exported constant are tied to the
// writers here: the real lock file and a real request file have them.
func TestOwnedSetCoversTheLockAndTheRequestsOfTheWatchDaemon(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := lockfile.Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if name := filepath.Base(l.Path()); name != lockFileName || !ownedInStateDir(name) {
		t.Errorf("the lock file is %s, purge owns %s", name, lockFileName)
	}
	name, err := requests.Submit(dir, requests.Request{Action: requests.ActionAck, IncidentID: "0123abcd"})
	if err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(filepath.Join(dir, requests.DirName))
	if err != nil || len(ents) != 1 {
		t.Fatalf("the spool holds %v (%v), want the one request", ents, err)
	}
	for _, n := range []string{name, ents[0].Name()} {
		if !ownedInRequestsDir(filepath.Base(n)) {
			t.Errorf("the request %s is not owned", n)
		}
	}
	// The rest come from the writers' constants; each is owned, and the
	// leftovers of the atomic writer too.
	for _, n := range []string{incident.FileName, audit.FileName, watch.CursorFile, watch.BaselineFile, watch.BaselineAsideFile, securefile.TempPrefix + "0123"} {
		if !ownedInStateDir(n) {
			t.Errorf("%s is not owned", n)
		}
	}
	if !ownedInRequestsDir(securefile.TempPrefix + "0123") {
		t.Error("the temporary file of a killed submit is not owned")
	}
	for _, n := range []string{"req-1", "req-01234567890123456789-0123456789ABCDEF0123456789abcdef", "notes.txt", "watch.lock"} {
		if ownedInRequestsDir(n) {
			t.Errorf("%s is owned in the spool", n)
		}
	}
	for _, n := range []string{"cursor.bak", "audit.jsonl.1", "watch.lock~", requests.DirName} {
		if ownedInStateDir(n) {
			t.Errorf("%s is owned in state_dir", n)
		}
	}
}
