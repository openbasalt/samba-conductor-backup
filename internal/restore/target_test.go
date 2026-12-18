package restore

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestPrepareTarget: the target ends up traversable by every user (the
// restored DC serves SYSVOL from it as the connecting user), whatever the
// umask, and an existing directory keeps its other bits.
func TestPrepareTarget(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	dir := t.TempDir()

	// New, under a restrictive umask (sc-dc-init, root shells).
	newT := filepath.Join(dir, "a", "restore")
	var log bytes.Buffer
	if err := prepareTarget(newT, &log); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(newT); st.Mode().Perm() != 0o755 {
		t.Fatalf("new target mode %o", st.Mode().Perm())
	}

	// Existing and private: opened up for traversal and listing, logged.
	priv := filepath.Join(dir, "private")
	if err := os.Mkdir(priv, 0o700); err != nil {
		t.Fatal(err)
	}
	log.Reset()
	if err := prepareTarget(priv, &log); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(priv); st.Mode().Perm() != 0o755 || !strings.Contains(log.String(), "mode 700 -> 755") {
		t.Fatalf("existing 0700 target: mode %o, log %q", st.Mode().Perm(), log.String())
	}

	// Already traversable: left alone, nothing logged.
	ok := filepath.Join(dir, "ok")
	if err := os.Mkdir(ok, 0o775); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(ok, 0o775)
	log.Reset()
	if err := prepareTarget(ok, &log); err != nil || log.Len() != 0 {
		t.Fatalf("%v %q", err, log.String())
	}
	if st, _ := os.Stat(ok); st.Mode().Perm() != 0o775 {
		t.Fatalf("mode changed to %o", st.Mode().Perm())
	}

	// A file or a symbolic link in its place is refused, the link's
	// target untouched.
	f := filepath.Join(dir, "file")
	_ = os.WriteFile(f, nil, 0o600)
	if err := prepareTarget(f, &log); err == nil {
		t.Fatal("file accepted")
	}
	link := filepath.Join(dir, "link")
	_ = os.Symlink(priv, link)
	_ = os.Chmod(priv, 0o700)
	if err := prepareTarget(link, &log); err == nil {
		t.Fatal("symbolic link accepted")
	}
	if st, _ := os.Stat(priv); st.Mode().Perm() != 0o700 {
		t.Fatalf("link target changed to %o", st.Mode().Perm())
	}
}
