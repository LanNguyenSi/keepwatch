package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/audit"
	"github.com/LanNguyenSi/keepwatch/internal/catalog"
	"github.com/LanNguyenSi/keepwatch/internal/config"
	"github.com/LanNguyenSi/keepwatch/internal/engine"
	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/execx/fake"
	"github.com/LanNguyenSi/keepwatch/internal/incident"
	"github.com/LanNguyenSi/keepwatch/internal/journal"
	"github.com/LanNguyenSi/keepwatch/internal/lockfile"
	"github.com/LanNguyenSi/keepwatch/internal/notify"
	"github.com/LanNguyenSi/keepwatch/internal/securefile"
	"github.com/LanNguyenSi/keepwatch/internal/watch"
)

const watchOn = "watch:\n  enabled: true\n"

// ntfyConfig names a channel; the tests replace the notifier, so nothing
// is ever sent to it.
const ntfyConfig = "notify:\n  ntfy:\n    url: http://127.0.0.1:9\n    topic: alerts\n"

// journalArgv is what the daemon streams on a first start (no cursor).
func journalArgv(t *testing.T) []string {
	t.Helper()
	args, err := journal.Args("")
	if err != nil {
		t.Fatal(err)
	}
	return append([]string{"journalctl"}, args...)
}

// startedStreamer closes started when the daemon first streams.
type startedStreamer struct {
	inner   execx.Streamer
	once    sync.Once
	started chan struct{}
}

func (s *startedStreamer) Stream(ctx context.Context, argv []string, opts execx.StreamOpts, on func([]byte) error) (execx.StreamResult, error) {
	s.once.Do(func() { close(s.started) })
	return s.inner.Stream(ctx, argv, opts, on)
}

// recNotifier records what it is asked to send.
type recNotifier struct {
	mu   sync.Mutex
	msgs []notify.Message
	got  chan struct{}
}

func (r *recNotifier) Send(_ context.Context, m notify.Message) error {
	r.mu.Lock()
	r.msgs = append(r.msgs, m)
	r.mu.Unlock()
	select {
	case r.got <- struct{}{}:
	default:
	}
	return nil
}

type watchFix struct {
	t        *testing.T
	stateDir string
	cfgPath  string
	fake     *fake.FakeStreamer
	streamer *startedStreamer
	env      env
}

// newWatchFix writes a configuration with extra and a state directory, and
// a streamer that follows the journal without lines until the run ends.
func newWatchFix(t *testing.T, extra string) *watchFix {
	t.Helper()
	dir := t.TempDir()
	w := &watchFix{t: t, stateDir: filepath.Join(dir, "state"), cfgPath: filepath.Join(dir, "keepwatch.yaml")}
	if err := os.Mkdir(w.stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := "state_dir: " + strconv.Quote(w.stateDir) + "\n" + extra
	if err := os.WriteFile(w.cfgPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	w.fake = fake.NewStreamer().Add(journalArgv(t), fake.Script{Follow: true})
	w.streamer = &startedStreamer{inner: w.fake, started: make(chan struct{})}
	w.env = env{streamer: w.streamer}
	return w
}

// syncBuffer is a buffer that the command writes while a test reads it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// run runs `keepwatch watch` with ctx as the signal context.
func (w *watchFix) run(ctx context.Context, args ...string) (int, string, string) {
	w.t.Helper()
	var errb syncBuffer
	code, out := w.runWith(ctx, &errb, args...)
	return code, out, errb.String()
}

func (w *watchFix) runWith(ctx context.Context, errb *syncBuffer, args ...string) (int, string) {
	e := w.env
	e.ctx = ctx
	var out bytes.Buffer
	code := dispatch(e, append([]string{"watch", "--config", w.cfgPath}, args...), &out, errb)
	return code, out.String()
}

// runUntilStarted runs the command and cancels its context ("a signal")
// once the daemon streams, or after a timeout. onStarted, when not nil,
// runs while the daemon streams, before the cancel, with the stderr
// written so far. The helper goroutine ends before runUntilStarted
// returns.
func (w *watchFix) runUntilStarted(onStarted func(stderr string), args ...string) (int, string, string) {
	w.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var errb syncBuffer
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		select {
		case <-w.streamer.started:
			if onStarted != nil {
				onStarted(errb.String())
			}
		case <-done:
		case <-time.After(10 * time.Second):
			w.t.Error("the daemon did not stream within 10s")
		}
	}()
	code, out := w.runWith(ctx, &errb, args...)
	close(done)
	wg.Wait()
	return code, out, errb.String()
}

// bounded is the context of a run that should end by itself: it is
// cancelled after 10s, so a run that wrongly keeps going ends with exit 0
// and fails its test instead of hanging.
func bounded(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func (w *watchFix) auditPath() string { return filepath.Join(w.stateDir, audit.FileName) }

// captureAssemble replaces the assembly seam for one test with one that
// records the injections and then runs the real Assemble.
func captureAssemble(t *testing.T) *watch.Injections {
	t.Helper()
	var got watch.Injections
	assembleWatch = func(cfg *config.Config, dir string, in watch.Injections) (*watch.Assembly, error) {
		got = in
		return watch.Assemble(cfg, dir, in)
	}
	t.Cleanup(func() { assembleWatch = watch.Assemble })
	return &got
}

// tornAudit leaves an audit log in dir that ends in a torn record and
// returns its bytes.
func tornAudit(t *testing.T, dir string) []byte {
	t.Helper()
	sd, err := securefile.OpenDir(dir, false, securefile.DefaultOwnerOf)
	if err != nil {
		t.Fatal(err)
	}
	aw, _, err := audit.Open(sd, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aw.Append(audit.Record{Time: time.Now(), Kind: audit.DaemonStart, Summary: "x"}); err != nil {
		t.Fatal(err)
	}
	aw.Close()
	sd.Close()
	p := filepath.Join(dir, audit.FileName)
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"seq":2,"ti`)
	f.Close()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A cancelled context (SIGTERM or SIGINT in the real command) is a clean
// stop: exit 0, the journal was followed with the streamer of the
// environment, and without --notify the notifier is a nil interface, so
// the daemon runs without a worker.
func TestWatchStopsCleanlyWithoutNotifier(t *testing.T) {
	w := newWatchFix(t, watchOn)
	inj := captureAssemble(t)
	code, stdout, stderr := w.runUntilStarted(nil)
	if code != ExitOK || stdout != "" || stderr != "" {
		t.Fatalf("exit = %d stdout = %q stderr = %q, want 0 and no output", code, stdout, stderr)
	}
	if inj.Notifier != nil {
		t.Errorf("notifier = %#v, want a nil interface (no worker)", inj.Notifier)
	}
	if inj.Streamer != execx.Streamer(w.streamer) || inj.Clock == nil {
		t.Errorf("injections %+v: not the streamer and clock of the environment", inj)
	}
	if calls := w.fake.Calls(); len(calls) != 1 || !slices.Equal(calls[0].Argv, journalArgv(t)) {
		t.Errorf("stream calls %+v", calls)
	}
	if _, err := os.Stat(w.auditPath()); err != nil {
		t.Errorf("no audit log: %v", err)
	}
	l, err := lockfile.Acquire(w.stateDir)
	if err != nil {
		t.Fatalf("the lock was not released: %v", err)
	}
	l.Release()
}

// With --notify the notifier of the environment reaches the daemon and
// sends: the recovery of a torn audit tail is notified at start.
func TestWatchNotifyRunsTheWorker(t *testing.T) {
	w := newWatchFix(t, watchOn+ntfyConfig)
	tornAudit(t, w.stateDir)
	rec := &recNotifier{got: make(chan struct{}, 1)}
	w.env.notifier = rec
	inj := captureAssemble(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		select {
		case <-rec.got:
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("nothing was sent within 10s")
		}
	}()
	code, _, stderr := w.run(ctx, "--notify")
	close(done)
	wg.Wait()
	if code != ExitOK {
		t.Fatalf("exit = %d stderr = %q", code, stderr)
	}
	if inj.Notifier != notify.Notifier(rec) {
		t.Errorf("notifier = %#v, want the one of the environment", inj.Notifier)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.msgs) == 0 {
		t.Fatal("no message was sent")
	}
}

// --notify without notify.ntfy is a configuration problem, as in check:
// exit 3 before the lock is taken or anything is opened.
func TestWatchNotifyWithoutNtfyExits3(t *testing.T) {
	w := newWatchFix(t, watchOn)
	code, _, stderr := w.run(bounded(t), "--notify")
	if code != ExitInternal || !strings.Contains(stderr, "notify.ntfy is not configured") {
		t.Fatalf("exit = %d stderr = %q, want 3 naming notify.ntfy", code, stderr)
	}
	if _, err := os.Stat(w.auditPath()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the audit log was opened: %v", err)
	}
}

// watch.enabled false (the default) refuses with exit 3 and says how to
// enable it; nothing is opened and journalctl is not run.
func TestWatchDisabledRefuses(t *testing.T) {
	for _, extra := range []string{"", "watch:\n  enabled: false\n"} {
		w := newWatchFix(t, extra)
		code, _, stderr := w.run(bounded(t))
		if code != ExitInternal || !strings.Contains(stderr, "set watch.enabled: true") {
			t.Errorf("%q: exit = %d stderr = %q, want 3 with how to enable", extra, code, stderr)
		}
		if _, err := os.Stat(w.auditPath()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%q: the audit log was opened: %v", extra, err)
		}
		if calls := w.fake.Calls(); len(calls) != 0 {
			t.Errorf("%q: journalctl ran: %+v", extra, calls)
		}
	}
}

// A second instance stops at the lock: exit 1 with a clear message, and it
// never reaches the audit log, whose torn tail it would otherwise repair.
func TestWatchSecondInstanceStopsAtTheLock(t *testing.T) {
	w := newWatchFix(t, watchOn)
	before := tornAudit(t, w.stateDir)
	l, err := lockfile.Acquire(w.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	code, _, stderr := w.run(bounded(t))
	if code != ExitError || !strings.Contains(stderr, "another keepwatch watch is running") || !strings.Contains(stderr, "watch.lock") {
		t.Fatalf("exit = %d stderr = %q, want 1 naming the lock", code, stderr)
	}
	after, err := os.ReadFile(w.auditPath())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("the audit log changed:\nbefore %q\nafter  %q", before, after)
	}
	if calls := w.fake.Calls(); len(calls) != 0 {
		t.Errorf("journalctl ran: %+v", calls)
	}
}

// A state directory that cannot be locked (here: missing) exits 3.
func TestWatchUnusableStateDirExits3(t *testing.T) {
	w := newWatchFix(t, watchOn)
	if err := os.Remove(w.stateDir); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := w.run(bounded(t))
	if code != ExitInternal || !strings.Contains(stderr, "cannot lock the state directory") {
		t.Fatalf("exit = %d stderr = %q, want 3", code, stderr)
	}
}

// A refusal of Assemble is a failed start: exit 3 with the reason, the
// assembly is not closed (Assemble closed what it opened) and the lock is
// released.
func TestWatchAssembleRefusalExits3(t *testing.T) {
	w := newWatchFix(t, watchOn)
	if err := os.WriteFile(filepath.Join(w.stateDir, incident.FileName), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := w.run(bounded(t))
	if code != ExitInternal || !strings.Contains(stderr, "cannot start: watch: incident store") {
		t.Fatalf("exit = %d stderr = %q, want 3 naming the incident store", code, stderr)
	}
	if calls := w.fake.Calls(); len(calls) != 0 {
		t.Errorf("journalctl ran: %+v", calls)
	}
	l, err := lockfile.Acquire(w.stateDir)
	if err != nil {
		t.Fatalf("the lock was not released: %v", err)
	}
	l.Release()
}

// countClose replaces the close seam: it closes for real and returns err
// after that.
func countClose(t *testing.T, err error) *int {
	t.Helper()
	n := new(int)
	closeAssembly = func(a *watch.Assembly) error {
		*n++
		if cerr := a.Close(); cerr != nil {
			return cerr
		}
		return err
	}
	t.Cleanup(func() { closeAssembly = (*watch.Assembly).Close })
	return n
}

// journalctl that cannot be started ends the run with an error: exit 1,
// never 0, so the service manager starts it again; the assembly is still
// closed.
func TestWatchFailedRunExitsNonZeroAndCloses(t *testing.T) {
	w := newWatchFix(t, watchOn)
	w.fake.AddError(journalArgv(t), execx.ErrNotFound)
	closes := countClose(t, nil)
	code, _, stderr := w.run(bounded(t))
	if code != ExitError || !strings.Contains(stderr, "stopped:") || !strings.Contains(stderr, "cannot be started") {
		t.Fatalf("exit = %d stderr = %q, want 1 with the reason", code, stderr)
	}
	if *closes != 1 {
		t.Errorf("Close ran %d times, want 1", *closes)
	}
}

// A failing Close after a clean stop makes the exit non-zero; after a
// failed run the exit code of the run stays.
func TestWatchCloseErrorIsReported(t *testing.T) {
	boom := errors.New("close failed")
	w := newWatchFix(t, watchOn)
	closes := countClose(t, boom)
	code, _, stderr := w.runUntilStarted(nil)
	if code != ExitError || !strings.Contains(stderr, "closing: close failed") || *closes != 1 {
		t.Fatalf("exit = %d stderr = %q closes = %d, want 1 with the close error", code, stderr, *closes)
	}

	w = newWatchFix(t, watchOn)
	w.fake.AddError(journalArgv(t), execx.ErrNotFound)
	countClose(t, boom)
	if code, _, stderr := w.run(bounded(t)); code != ExitError || !strings.Contains(stderr, "closing: close failed") {
		t.Errorf("after a failed run: exit = %d stderr = %q", code, stderr)
	}
}

// The entries of authorized_keys.expected the login rule cannot use are
// told on stderr before the daemon runs, one escaped line each.
func TestWatchReportsDroppedKeys(t *testing.T) {
	long := strings.Repeat("u", 65)
	keys := "authorized_keys:\n  expected:\n    \"bad\\auser\": [\"SHA256:" + strings.Repeat("A", 43) + "\"]\n    " + long + ": [\"SHA256:" + strings.Repeat("B", 43) + "\"]\n"
	w := newWatchFix(t, watchOn+keys)
	var early string
	code, _, stderr := w.runUntilStarted(func(s string) { early = s })
	want := `keepwatch watch: warning: authorized_keys.expected: user "bad\x07user" is not a usable user name, its 1 keys are not known to the login rule` + "\n" +
		`keepwatch watch: warning: authorized_keys.expected: user "` + long + `" is not a usable user name, its 1 keys are not known to the login rule` + "\n"
	if code != ExitOK || stderr != want {
		t.Fatalf("exit = %d stderr:\n%s\nwant:\n%s", code, stderr, want)
	}
	if early != want {
		t.Errorf("stderr when the daemon started streaming:\n%s\nwant the warnings before the run:\n%s", early, want)
	}
}

// The command escapes each Dropped entry itself, whatever the library put
// in it: a raw escape sequence and a newline stay on one visible line.
func TestWatchEscapesDroppedEntries(t *testing.T) {
	w := newWatchFix(t, watchOn)
	assembleWatch = func(cfg *config.Config, dir string, in watch.Injections) (*watch.Assembly, error) {
		a, err := watch.Assemble(cfg, dir, in)
		if err == nil {
			a.Dropped = append(a.Dropped, "x\x1b[2Jy\nz")
		}
		return a, err
	}
	t.Cleanup(func() { assembleWatch = watch.Assemble })
	code, _, stderr := w.runUntilStarted(nil)
	if want := `keepwatch watch: warning: x\x1b[2Jy\nz` + "\n"; code != ExitOK || stderr != want {
		t.Fatalf("exit = %d stderr = %q, want %q", code, stderr, want)
	}
}

// The lock of state_dir is held while the daemon streams and still inside
// Close; it is free once the command returned.
func TestWatchHoldsTheLockUntilClose(t *testing.T) {
	w := newWatchFix(t, watchOn)
	held := func(where string) {
		l, err := lockfile.Acquire(w.stateDir)
		switch {
		case err == nil:
			l.Release()
			t.Errorf("%s: the lock of state_dir is free", where)
		case !errors.Is(err, lockfile.ErrLocked):
			t.Errorf("%s: %v, want ErrLocked", where, err)
		}
	}
	inClose := false
	closeAssembly = func(a *watch.Assembly) error {
		inClose = true
		held("in Close")
		return a.Close()
	}
	t.Cleanup(func() { closeAssembly = (*watch.Assembly).Close })
	code, _, stderr := w.runUntilStarted(func(string) { held("while streaming") })
	if code != ExitOK || !inClose {
		t.Fatalf("exit = %d close ran = %t stderr = %q", code, inClose, stderr)
	}
	l, err := lockfile.Acquire(w.stateDir)
	if err != nil {
		t.Fatalf("the lock was not released: %v", err)
	}
	l.Release()
}

// The real command streams through execx.Real, and that streamer allows
// journalctl and nothing else: not the programs of the checks.
func TestWatchStreamerAllowsOnlyJournalctl(t *testing.T) {
	if !slices.Equal(watchPrograms, []string{"journalctl"}) {
		t.Fatalf("watchPrograms = %v", watchPrograms)
	}
	// Every program of the checks, and two any host has, exist in a search
	// directory of this test; only journalctl may resolve.
	cat, err := catalog.Base()
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	names := append(engine.Programs(cat), "journalctl", "cat", "sh")
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r := journalStreamer(execx.WithSearchDirs(bin))
	for _, n := range names {
		_, err := r.Resolve(n)
		if n == "journalctl" {
			if err != nil {
				t.Errorf("journalctl: %v", err)
			}
		} else if !errors.Is(err, execx.ErrNotAllowed) {
			t.Errorf("%s: %v, want ErrNotAllowed", n, err)
		}
	}

	// Without a streamer in the environment the command uses that one.
	w := newWatchFix(t, watchOn)
	w.env.streamer = nil
	var got execx.Streamer
	assembleWatch = func(_ *config.Config, _ string, in watch.Injections) (*watch.Assembly, error) {
		got = in.Streamer
		return nil, errors.New("stop here")
	}
	t.Cleanup(func() { assembleWatch = watch.Assemble })
	if code, _, _ := w.run(bounded(t)); code != ExitInternal {
		t.Fatalf("exit = %d", code)
	}
	real, ok := got.(*execx.Real)
	if !ok {
		t.Fatalf("streamer %T, want *execx.Real", got)
	}
	for _, p := range []string{"cat", "sh"} {
		if _, err := real.Resolve(p); !errors.Is(err, execx.ErrNotAllowed) {
			t.Errorf("%s: %v, want ErrNotAllowed", p, err)
		}
	}
}

// The help of watch names its exit codes.
func TestWatchHelpNamesExitCodes(t *testing.T) {
	code, stdout, stderr := run("watch", "-h")
	if code != ExitOK || stderr != "" {
		t.Fatalf("exit = %d stderr = %q", code, stderr)
	}
	for _, want := range []string{"Usage: keepwatch watch", "-notify", "Exit codes:", "0  stopped by SIGTERM or SIGINT", "1  another keepwatch watch holds the lock", "3  the configuration"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("help lacks %q:\n%s", want, stdout)
		}
	}
}

// With the signal context of the real command, SIGTERM stops the daemon
// with exit 0, and a second SIGTERM during the shutdown neither kills the
// process nor skips the close.
func TestWatchSecondSignalDoesNotSkipClose(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no SIGTERM")
	}
	w := newWatchFix(t, watchOn)
	e, stop := prodEnv()
	defer stop()
	// The test can end the run itself if no signal gets through.
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	e.ctx = ctx
	e.streamer = w.streamer
	inClose, proceed := make(chan struct{}), make(chan struct{})
	closed := false
	closeAssembly = func(a *watch.Assembly) error {
		close(inClose)
		<-proceed
		closed = true
		return a.Close()
	}
	t.Cleanup(func() { closeAssembly = (*watch.Assembly).Close })
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	// SIGTERM is sent only while the handler of prodEnv is registered:
	// finished is set under mu before stop runs.
	var mu sync.Mutex
	finished := false
	sigterm := func() {
		mu.Lock()
		defer mu.Unlock()
		if finished {
			return
		}
		if err := self.Signal(syscall.SIGTERM); err != nil {
			t.Error(err)
		}
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(proceed)
		select {
		case <-w.streamer.started:
		case <-done:
			return
		case <-time.After(10 * time.Second):
			t.Error("the daemon did not stream within 10s")
			cancel()
			return
		}
		sigterm()
		select {
		case <-inClose:
		case <-done:
			return
		case <-time.After(10 * time.Second):
			t.Error("Close was not reached within 10s")
			return
		}
		sigterm()
		time.Sleep(50 * time.Millisecond) // let a lost second signal act
	}()
	var out bytes.Buffer
	var errb syncBuffer
	code := dispatch(e, []string{"watch", "--config", w.cfgPath}, &out, &errb)
	close(done)
	wg.Wait()
	mu.Lock()
	finished = true
	mu.Unlock()
	if code != ExitOK || !closed {
		t.Fatalf("exit = %d closed = %t stderr = %q", code, closed, errb.String())
	}
}

// A configuration that cannot be loaded exits 3: a missing file, and one
// with problems, each told on its own line.
func TestWatchBadConfigExits3(t *testing.T) {
	w := newWatchFix(t, watchOn)
	w.cfgPath = filepath.Join(t.TempDir(), "missing.yaml")
	if code, _, stderr := w.run(bounded(t)); code != ExitInternal || !strings.Contains(stderr, "missing.yaml") {
		t.Errorf("missing file: exit = %d stderr = %q, want 3", code, stderr)
	}
	w = newWatchFix(t, watchOn+"bogus: 1\n")
	if code, _, stderr := w.run(bounded(t)); code != ExitInternal || !strings.Contains(stderr, "bogus") {
		t.Errorf("unknown key: exit = %d stderr = %q, want 3", code, stderr)
	}
}
