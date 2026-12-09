package probes_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/probes"
)

// CheckDir is run by the check service as root on a path an operator named,
// which can sit in a directory a user controls. It must refuse a node that is
// not a directory without opening it: opening a FIFO releases a process that
// waits to write to it.
func TestCheckDirDoesNotOpenAFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	opened := make(chan error, 1)
	go func() {
		w, err := os.OpenFile(path, os.O_WRONLY, 0) // blocks until a reader opens the FIFO
		if err == nil {
			w.Close()
		}
		opened <- err
	}()
	time.Sleep(100 * time.Millisecond) // let the writer reach open(2)

	if err := (probes.OSFS{}).CheckDir(path); err == nil {
		t.Fatal("a FIFO is not a directory")
	}
	select {
	case <-opened:
		t.Fatal("CheckDir opened the FIFO")
	case <-time.After(300 * time.Millisecond):
	}

	// release the writer so that the goroutine ends
	r, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	select {
	case err := <-opened:
		if err != nil {
			t.Fatalf("writer: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the writer was not released")
	}
}

// The bounds that TestMaxFileSizeHoldsTheWorstCaseState counts for the kinds
// with a bounded list. When one of them changes, change the literals in
// internal/state/keyset_test.go with it.
func TestListBoundsMatchTheStateSizeTest(t *testing.T) {
	if probes.MaxAgeGlobs != 50 {
		t.Errorf("maxAgeGlobs = %d, the state size test counts 50 items for file_age", probes.MaxAgeGlobs)
	}
	if probes.MaxDockerContainers != 500 {
		t.Errorf("maxDockerContainers = %d, the state size test counts 500 items for docker_health", probes.MaxDockerContainers)
	}
}
