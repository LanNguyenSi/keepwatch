// Package securefile holds the trust checks and the atomic write dance for the
// files keepwatch keeps in its state directory (incidents, audit log, cursor,
// baseline, requests, lock), so that they exist once for new code.
//
// The rules follow the state package, which stays as it is: the directory must
// be a real directory (not a symlink), owned by uid 0 or the running user and
// not writable by group or other; every file is opened relative to an os.Root
// of that directory, without following links, must be a regular file with the
// same owner rule and no group/other write bit, and is read or written within
// a size cap. Permissions are mode bits and owner only (known limit).
package securefile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var (
	// ErrInvalidName is returned for a name that is not a single plain path
	// component.
	ErrInvalidName = errors.New("invalid file name")
	// ErrTooLarge is returned when data or a file exceeds the size cap.
	ErrTooLarge = errors.New("larger than the size limit")
	// ErrUntrusted is returned when a directory or file fails a trust check
	// (symlink, wrong type, foreign owner, group/other writable, swapped).
	ErrUntrusted = errors.New("not trusted")
	// ErrInvalidSize is returned for a size cap that is negative or so large
	// that the cap plus one overflows.
	ErrInvalidSize = errors.New("invalid size limit")
	// ErrChanged is returned when a file kept being replaced while it was
	// opened, so no stable version could be looked at. It is not a trust
	// failure (it does not wrap ErrUntrusted); the caller may retry.
	ErrChanged = errors.New("file kept changing while it was being opened")
)

// OwnerOf reports the uid that owns the file described by fi. Tests inject one
// to simulate foreign owners without privileges.
type OwnerOf func(fi fs.FileInfo) (int, error)

// DefaultOwnerOf reads the owner from the Stat_t of fi.
func DefaultOwnerOf(fi fs.FileInfo) (int, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("cannot determine the owner of %s", fi.Name())
	}
	return int(st.Uid), nil
}

// getuid is the user keepwatch runs as; tests replace it.
var getuid = os.Getuid

func trustedOwner(uid int) bool { return uid == 0 || uid == getuid() }

func wantOwner() string {
	if u := getuid(); u != 0 {
		return fmt.Sprintf("uid 0 or %d", u)
	}
	return "uid 0"
}

// tempPrefix starts every temporary name. A valid name never starts with a
// dot, so a temporary name cannot be the name of a real file.
const tempPrefix = ".kwtmp-"

// TempPrefix is tempPrefix for the code that removes what a crash left
// behind (a write that was killed between creating the temporary file and
// renaming it leaves a file whose name starts with it).
const TempPrefix = tempPrefix

// openAttempts bounds how often a look/open/compare sequence is repeated when
// the file is replaced while it is being opened.
const openAttempts = 5

func checkMax(maxSize int64) error {
	if maxSize < 0 || maxSize == math.MaxInt64 {
		return fmt.Errorf("%d: %w", maxSize, ErrInvalidSize)
	}
	return nil
}

// hooks are the steps of a write that tests make fail or interleave.
type hooks struct {
	write      func(f *os.File, b []byte) (int, error)
	sync       func(f *os.File) error
	rename     func(r *os.Root, oldname, newname string) error
	syncDir    func(d *os.File) error
	dirChecked func()
	beforeLink func()
	afterLink  func()
	beforeOpen func()
	afterOpen  func()
	afterStat  func()
	tempName   func() (string, error)
}

func defaultHooks() hooks {
	return hooks{
		write:      func(f *os.File, b []byte) (int, error) { return f.Write(b) },
		sync:       func(f *os.File) error { return f.Sync() },
		rename:     func(r *os.Root, o, n string) error { return r.Rename(o, n) },
		syncDir:    func(d *os.File) error { return d.Sync() },
		dirChecked: func() {},
		beforeLink: func() {},
		afterLink:  func() {},
		beforeOpen: func() {},
		afterOpen:  func() {},
		afterStat:  func() {},
		tempName:   randomTempName,
	}
}

func randomTempName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return tempPrefix + hex.EncodeToString(b[:]), nil
}

// Dir is a trusted directory, opened as an os.Root.
type Dir struct {
	path    string
	root    *os.Root
	ownerOf OwnerOf
	hooks   hooks
}

// Close releases the directory.
func (d *Dir) Close() error { return d.root.Close() }

// Path returns the cleaned path the directory was opened with.
func (d *Dir) Path() string { return d.path }

func checkDirInfo(path string, fi fs.FileInfo, ownerOf OwnerOf) error {
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s: must be a real directory, it is a symlink: %w", path, ErrUntrusted)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s: must be a directory: %w", path, ErrUntrusted)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: permissions 0%03o allow group or other writes: %w", path, fi.Mode().Perm(), ErrUntrusted)
	}
	uid, err := ownerOf(fi)
	if err != nil {
		return err
	}
	if !trustedOwner(uid) {
		return fmt.Errorf("%s: owned by uid %d, want %s: %w", path, uid, wantOwner(), ErrUntrusted)
	}
	return nil
}

// OpenDir checks path and opens it. With create the directory is made (mode
// 0700) when absent; without it an absent directory is fs.ErrNotExist. A nil
// ownerOf means DefaultOwnerOf.
//
// The check is made on the path (Lstat, so a symlink is seen) and the opened
// directory must be the very directory that was checked, so a swap between
// the two is caught. Ancestors of path are not examined (known limit), and
// neither is a swap of path itself for a FIFO: if path is replaced by a FIFO
// between the look and the open, OpenDir blocks in the open (known limit;
// needs write access to the parent, like the ancestors).
func OpenDir(path string, create bool, ownerOf OwnerOf) (*Dir, error) {
	return openDir(path, create, ownerOf, defaultHooks())
}

func openDir(path string, create bool, ownerOf OwnerOf, h hooks) (*Dir, error) {
	if ownerOf == nil {
		ownerOf = DefaultOwnerOf
	}
	// Clean first, so that a trailing "/" or "/." cannot make the kernel
	// follow a symlink that Lstat would otherwise report.
	c := filepath.Clean(path)
	if !filepath.IsAbs(c) || c == string(filepath.Separator) {
		return nil, fmt.Errorf("%q: must be an absolute path other than /", path)
	}
	path = c
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) && create {
		if err = os.MkdirAll(path, 0o700); err != nil {
			return nil, err
		}
		fi, err = os.Lstat(path)
	}
	if err != nil {
		return nil, err
	}
	if err := checkDirInfo(path, fi, ownerOf); err != nil {
		return nil, err
	}
	h.dirChecked()
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	rfi, err := root.Lstat(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	if !os.SameFile(fi, rfi) {
		root.Close()
		return nil, fmt.Errorf("%s: changed while it was being opened: %w", path, ErrUntrusted)
	}
	if err := checkDirInfo(path, rfi, ownerOf); err != nil {
		root.Close()
		return nil, err
	}
	return &Dir{path: path, root: root, ownerOf: ownerOf, hooks: h}, nil
}

// validName accepts a single plain path component: not empty, no separator,
// no NUL, and no leading dot (which also rules out "." and ".." and keeps
// temporary names, which start with a dot, apart from real names).
func validName(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("%w: empty", ErrInvalidName)
	case strings.HasPrefix(name, "."):
		return fmt.Errorf("%w: %q starts with a dot", ErrInvalidName, name)
	case strings.ContainsAny(name, "/\\\x00"):
		return fmt.Errorf("%w: %q is not a single path component", ErrInvalidName, name)
	}
	return nil
}

// validEntry accepts the name of any entry of the directory: a single path
// component that is not empty, not "." or "..", and holds no separator and no
// NUL. Unlike validName it allows a leading dot, so that an entry nobody
// should have made (a leftover temporary file, a stray ".x") can be looked at
// and removed. It is the rule for Lstat and RemoveAll only; the methods that
// read or write a file keep validName.
func validEntry(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("%w: empty", ErrInvalidName)
	case name == "." || name == "..":
		return fmt.Errorf("%w: %q is not an entry of the directory", ErrInvalidName, name)
	case strings.ContainsAny(name, "/\x00"):
		return fmt.Errorf("%w: %q is not a single path component", ErrInvalidName, name)
	}
	return nil
}

func (d *Dir) filePath(name string) string { return d.path + string(os.PathSeparator) + name }

// checkFile applies the file rules to an opened file's info.
func (d *Dir) checkFile(name string, fi fs.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file (%s): %w", d.filePath(name), fi.Mode().Type(), ErrUntrusted)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s has permissions 0%03o that allow group or other writes: %w", d.filePath(name), fi.Mode().Perm(), ErrUntrusted)
	}
	uid, err := d.ownerOf(fi)
	if err != nil {
		return fmt.Errorf("cannot tell who owns %s: %w", d.filePath(name), err)
	}
	if !trustedOwner(uid) {
		return fmt.Errorf("%s is owned by uid %d, want %s: %w", d.filePath(name), uid, wantOwner(), ErrUntrusted)
	}
	return nil
}

// WriteAtomic replaces the file name with data: a temporary file in the same
// directory (mode 0600, created exclusively without following links) is
// written and flushed, renamed over name, and the directory is flushed.
// Whatever fails before the rename, the previous file stays as it was and the
// temporary file is removed. An error after the rename (the directory flush)
// means the new content is in place but may not be durable. data above
// maxSize is refused before anything is written.
func (d *Dir) WriteAtomic(name string, data []byte, maxSize int64) (err error) {
	if err := validName(name); err != nil {
		return err
	}
	if err := checkMax(maxSize); err != nil {
		return err
	}
	if int64(len(data)) > maxSize {
		return fmt.Errorf("%s: %d bytes, larger than the limit %d: %w", d.filePath(name), len(data), maxSize, ErrTooLarge)
	}
	tmp, err := d.hooks.tempName()
	if err != nil {
		return err
	}
	f, err := d.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	// After a successful rename the temporary name is gone and the removal is
	// a no-op; after any failure it removes the leftover.
	defer func() {
		f.Close()
		_ = d.root.Remove(tmp)
	}()
	n, werr := d.hooks.write(f, data)
	if werr != nil {
		return werr
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	if err = d.hooks.sync(f); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = d.hooks.rename(d.root, tmp, name); err != nil {
		return err
	}
	dir, err := d.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return d.hooks.syncDir(dir)
}

// Link makes newname a hard link to the file oldname, both inside the
// directory, through the directory that was opened and checked (never through
// a second open by path). oldname must pass the same checks as in ReadCapped
// (a regular file, not a symlink, a trusted owner, no group/other write bit);
// its size does not matter. newname must not exist: the link itself refuses
// when something is there, a dangling symlink included, and nothing is
// replaced (the error matches fs.ErrExist). After the link, newname must name
// the very file that was checked; if oldname was swapped between the check and
// the link, the new link is removed again and ErrUntrusted is returned. The
// checked file stays open until that comparison is made: an open file keeps
// its inode number from being reused, which on Linux a file created right
// after an unlink would otherwise get, and the comparison would accept it. The
// directory is flushed afterwards; an error from that flush means the link is
// in place but may not be durable.
func (d *Dir) Link(oldname, newname string) error {
	if err := validName(oldname); err != nil {
		return err
	}
	if err := validName(newname); err != nil {
		return err
	}
	f, fi, _, err := d.openChecked(oldname, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	d.hooks.beforeLink()
	if err := d.root.Link(oldname, newname); err != nil {
		return err
	}
	d.hooks.afterLink()
	li, err := d.root.Lstat(newname)
	if err != nil || !os.SameFile(li, fi) {
		// With no other writer in the directory, only the link made by this
		// call can be at newname: the link refuses an existing name.
		_ = d.root.Remove(newname)
		if err != nil {
			return err
		}
		return fmt.Errorf("%s was replaced while it was being linked: %w", d.filePath(oldname), ErrUntrusted)
	}
	dir, err := d.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return d.hooks.syncDir(dir)
}

// Remove removes the file name (or an empty directory of that name) through
// the opened directory. A symlink is removed itself, never followed. A
// missing name returns an error for which errors.Is(err, fs.ErrNotExist)
// holds. The directory is not flushed here: a Link or WriteAtomic that
// follows flushes it.
func (d *Dir) Remove(name string) error {
	if err := validName(name); err != nil {
		return err
	}
	return d.root.Remove(name)
}

// openChecked looks at name, opens it without following links and checks that
// the path still names the opened file afterwards. With create, a file that
// was absent at the look is created (the returned created is true) and is
// removed again if a trust check on it fails.
//
// os.Root follows a link whose target stays inside the directory even with
// O_NOFOLLOW, so that flag alone is not relied on: the first look names a
// symlink or any non-regular entry before anything is opened, and the second
// look after the open catches a link planted in between. A file that was
// replaced by a rename between the open and the second look (a concurrent
// WriteAtomic) is not tampering: the sequence is repeated a few times, and
// ErrChanged is returned if it never settles. A file that appears between the
// look and an exclusive create is retried as an existing file.
//
// O_NONBLOCK keeps an open of a FIFO swapped in after the first look from
// blocking. What happens next depends on the access mode: a write-only open
// of a FIFO without a reader fails (ENXIO) and is reported as not a regular
// file; a read-only or a read-write open succeeds, and the regular-file check
// on the opened file then rejects it, so no FIFO is ever returned to the
// caller.
func (d *Dir) openChecked(name string, flag int, perm os.FileMode) (f *os.File, fi fs.FileInfo, created bool, err error) {
	for range openAttempts {
		li, lerr := d.root.Lstat(name)
		switch {
		case lerr == nil && li.Mode()&os.ModeSymlink != 0:
			return nil, nil, false, fmt.Errorf("%s is a symlink, it is not followed: %w", d.filePath(name), ErrUntrusted)
		case lerr == nil && !li.Mode().IsRegular():
			return nil, nil, false, fmt.Errorf("%s is not a regular file (%s): %w", d.filePath(name), li.Mode().Type(), ErrUntrusted)
		case lerr != nil && !errors.Is(lerr, fs.ErrNotExist):
			return nil, nil, false, lerr
		}
		absent := lerr != nil
		d.hooks.beforeOpen()
		oflag := flag | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
		if absent && flag&os.O_CREATE != 0 {
			// Exclusive: a file (or a link, even a dangling one) that appeared
			// after the look is never opened or created through, and a file
			// this call did not create is never removed again.
			oflag |= os.O_EXCL
		} else if !absent {
			// The file was there at the look: open it as it is. A create
			// here could create through a link swapped in meanwhile.
			oflag &^= os.O_CREATE
		}
		f, err = d.root.OpenFile(name, oflag, perm)
		switch {
		case err == nil:
		case absent && errors.Is(err, fs.ErrExist):
			continue
		case !absent && errors.Is(err, fs.ErrNotExist):
			// Removed or renamed away after the look; the next attempt sees
			// it absent (and creates it exclusively when asked to).
			continue
		case errors.Is(err, syscall.ENXIO), errors.Is(err, syscall.EISDIR), errors.Is(err, syscall.EOPNOTSUPP):
			return nil, nil, false, fmt.Errorf("%s is not a regular file (%v): %w", d.filePath(name), err, ErrUntrusted)
		case errors.Is(err, syscall.ELOOP), strings.Contains(err.Error(), "path escapes from parent"):
			return nil, nil, false, fmt.Errorf("%s is a link that is not followed (%v): %w", d.filePath(name), err, ErrUntrusted)
		default:
			return nil, nil, false, err
		}
		d.hooks.afterOpen()
		created = absent && flag&os.O_CREATE != 0
		fi, err = f.Stat()
		if err != nil {
			f.Close()
			return nil, nil, false, err
		}
		pi, perr := d.root.Lstat(name)
		if perr == nil && pi.Mode()&os.ModeSymlink != 0 {
			f.Close()
			return nil, nil, false, fmt.Errorf("%s is a symlink, it is not followed: %w", d.filePath(name), ErrUntrusted)
		}
		if cerr := d.checkFile(name, fi); cerr != nil {
			f.Close()
			if created && perr == nil && os.SameFile(pi, fi) {
				_ = d.root.Remove(name)
			}
			return nil, nil, false, cerr
		}
		if perr == nil && os.SameFile(pi, fi) {
			return f, fi, created, nil
		}
		// Replaced (or removed) between the open and the second look.
		f.Close()
	}
	return nil, nil, false, fmt.Errorf("%s: %w", d.filePath(name), ErrChanged)
}

// ReadCapped reads the file name. A missing file is an error for which
// errors.Is(err, fs.ErrNotExist) holds. The file must be a regular file with
// a trusted owner and no group/other write bit; a size above maxSize is
// refused before reading, and the read itself stops at maxSize+1 bytes so a
// file that grows meanwhile cannot make it unbounded. A file replaced by a
// concurrent WriteAtomic is read as one complete version, either the old or
// the new one. ErrChanged may be returned when the file keeps being replaced;
// the caller retries.
func (d *Dir) ReadCapped(name string, maxSize int64) ([]byte, error) {
	b, _, err := d.ReadCappedInfo(name, maxSize)
	return b, err
}

// ReadCappedInfo is ReadCapped that also returns the FileInfo of the file it
// opened and read (taken from the open file, not from the path), so the caller
// can apply a stricter rule than the ones above, for example "no permission
// bit beyond 0600", to the very file whose bytes it got instead of to an
// earlier look at the name. The info is returned only together with the
// bytes: whenever err is not nil, both the bytes and the info are nil.
func (d *Dir) ReadCappedInfo(name string, maxSize int64) ([]byte, fs.FileInfo, error) {
	if err := validName(name); err != nil {
		return nil, nil, err
	}
	if err := checkMax(maxSize); err != nil {
		return nil, nil, err
	}
	f, fi, _, err := d.openChecked(name, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	if fi.Size() > maxSize {
		return nil, nil, fmt.Errorf("%s is %d bytes, larger than the limit %d: %w", d.filePath(name), fi.Size(), maxSize, ErrTooLarge)
	}
	d.hooks.afterStat()
	b, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read %s: %w", d.filePath(name), err)
	}
	if int64(len(b)) > maxSize {
		return nil, nil, fmt.Errorf("%s grew beyond the limit %d while being read: %w", d.filePath(name), maxSize, ErrTooLarge)
	}
	return b, fi, nil
}

// OpenSelf opens the directory itself, read-only, through the directory that
// was opened and checked (never by its path, so what is listed is what the
// trust checks saw even if the path has been renamed or replaced since). The
// caller reads the entry names with ReadDir or Readdirnames, in chunks if the
// directory may be large, and closes the file. The entries are not looked at
// here: use Lstat for that.
func (d *Dir) OpenSelf() (*os.File, error) { return d.root.Open(".") }

// Lstat describes the entry name of the directory without following a
// symlink: a link is reported as a link. name is any single path component
// except "." and ".." (see validEntry), a leading dot included. A missing name
// is an error for which errors.Is(err, fs.ErrNotExist) holds.
func (d *Dir) Lstat(name string) (fs.FileInfo, error) {
	if err := validEntry(name); err != nil {
		return nil, err
	}
	return d.root.Lstat(name)
}

// RemoveAll removes the entry name of the directory through the opened
// directory, and everything below it if it is a directory. A symlink is
// removed itself, never its target. name follows the rule of Lstat. An entry
// that does not exist is not an error, so a repeated call is harmless. The
// directory is not flushed here.
func (d *Dir) RemoveAll(name string) error {
	if err := validEntry(name); err != nil {
		return err
	}
	return d.root.RemoveAll(name)
}

// OpenAppend opens name for appending (O_APPEND|O_CREATE, mode 0600, links
// not followed) and returns the file with its current size. An existing entry
// that is not a regular file is refused before it is opened, and an existing
// file gets the same owner and mode checks as in ReadCapped. A file already
// larger than maxSize is refused with ErrTooLarge, so the caller can rotate
// it. A file this call created is removed again if a later check fails, and
// the directory is flushed after a successful create. The caller closes the
// file.
//
// Every create is exclusive and happens only when the first look found the
// name absent. A file that was there at the look is opened without O_CREATE,
// so a link (even a dangling one) swapped in afterwards never makes the open
// create its target, and a file that someone else created is never removed by
// the cleanup. A file that vanishes or appears between the look and the open
// is handled by the next attempt. ErrChanged may be
// returned when the file keeps being replaced; the caller retries. The
// returned file is in non-blocking mode, which does not affect a regular file.
// If the directory flush after a create fails, the new file stays in place.
func (d *Dir) OpenAppend(name string, maxSize int64) (*os.File, int64, error) {
	return d.openAppend(name, maxSize, os.O_WRONLY)
}

// OpenAppendReadable is OpenAppend for a caller that also reads the file it
// appends to: the file is opened O_RDWR|O_APPEND on the same terms (same
// look, same trust checks, same size check, same create and cleanup rules,
// one code path), so reads at an offset (ReadAt) see the very file that the
// appends go to, with no second open by name. Writes still always land at
// the end. The caller closes the file.
func (d *Dir) OpenAppendReadable(name string, maxSize int64) (*os.File, int64, error) {
	return d.openAppend(name, maxSize, os.O_RDWR)
}

// openAppend is the one implementation behind OpenAppend and
// OpenAppendReadable; access is os.O_WRONLY or os.O_RDWR.
func (d *Dir) openAppend(name string, maxSize int64, access int) (*os.File, int64, error) {
	if err := validName(name); err != nil {
		return nil, 0, err
	}
	if err := checkMax(maxSize); err != nil {
		return nil, 0, err
	}
	f, fi, created, err := d.openChecked(name, access|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, 0, err
	}
	if fi.Size() > maxSize {
		f.Close()
		return nil, 0, fmt.Errorf("%s is %d bytes, larger than the limit %d: %w", d.filePath(name), fi.Size(), maxSize, ErrTooLarge)
	}
	if created {
		dir, err := d.root.Open(".")
		if err == nil {
			err = d.hooks.syncDir(dir)
			dir.Close()
		}
		if err != nil {
			f.Close()
			return nil, 0, err
		}
	}
	return f, fi.Size(), nil
}
