package restore

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// withUmask runs the test under umask m (root shells and services often
// use 077 or 027).
func withUmask(t *testing.T, m int) {
	t.Helper()
	old := syscall.Umask(m)
	t.Cleanup(func() { syscall.Umask(old) })
}

// searchableBase is a temporary directory that every user can search,
// like the usual parents of a target (/var/lib, /srv).
func searchableBase(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	for _, d := range []string{filepath.Dir(base), base} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return base
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
}

// mkdirMode creates d with exactly mode m, whatever the umask.
func mkdirMode(t *testing.T, d string, m os.FileMode) {
	t.Helper()
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, m); err != nil {
		t.Fatal(err)
	}
}

// TestPrepareTargetCreates: under umask 077 the target and its missing
// parents are created 0700 and become 0755 only through open (after a
// successful restore).
func TestPrepareTargetCreates(t *testing.T) {
	withUmask(t, 0o077)
	base := searchableBase(t)
	target := filepath.Join(base, "dc-restore", "2026", "restore")
	p, err := prepareTarget(target)
	if err != nil || p.warning != "" {
		t.Fatalf("%+v %v", p, err)
	}
	want := []string{filepath.Join(base, "dc-restore"), filepath.Join(base, "dc-restore", "2026"), target}
	if strings.Join(p.created, " ") != strings.Join(want, " ") {
		t.Fatalf("created %q", p.created)
	}
	for _, d := range want {
		if m := mode(t, d); m != 0o700 {
			t.Fatalf("%s before the restore: %o", d, m)
		}
	}
	if err := p.open(); err != nil {
		t.Fatal(err)
	}
	for _, d := range want {
		if m := mode(t, d); m != 0o755 {
			t.Fatalf("%s after the restore: %o", d, m)
		}
	}
}

// TestPrepareTargetExisting: an existing target is never changed; it must
// be searchable by others and not writable by group or others.
func TestPrepareTargetExisting(t *testing.T) {
	withUmask(t, 0o077)
	base := searchableBase(t)
	for i, m := range []os.FileMode{0o755, 0o711, 0o755 | os.ModeSetgid, 0o751} {
		d := filepath.Join(base, fmt.Sprintf("ok%d", i))
		mkdirMode(t, d, m)
		p, err := prepareTarget(d)
		if err != nil || len(p.created) != 0 || p.warning != "" {
			t.Fatalf("%v: %+v %v", m, p, err)
		}
		if err := p.open(); err != nil || mode(t, d) != m {
			t.Fatalf("%v changed to %v (%v)", m, mode(t, d), err)
		}
	}
	for i, c := range []struct {
		m   os.FileMode
		msg string
	}{
		{0o700, "not searchable by others"},
		{0o750, "not searchable by others"},
		{0o700 | os.ModeSetgid, "not searchable by others"},
		{0o775, "writable by group or others"},
		{0o757, "writable by group or others"},
		{0o777 | os.ModeSticky, "writable by group or others"},
	} {
		d := filepath.Join(base, fmt.Sprintf("bad%d", i))
		mkdirMode(t, d, c.m)
		if _, err := prepareTarget(d); err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%v: %v", c.m, err)
		}
		if mode(t, d) != c.m {
			t.Errorf("%v: changed to %v", c.m, mode(t, d))
		}
	}
	// A file, a symbolic link (even to a good directory) or a relative
	// path is refused.
	f := filepath.Join(base, "file")
	_ = os.WriteFile(f, nil, 0o600)
	link := filepath.Join(base, "link")
	_ = os.Symlink(filepath.Join(base, "ok0"), link)
	for _, d := range []string{f, link, "rel/restore", base + "/x/../y", "/"} {
		if _, err := prepareTarget(d); err == nil {
			t.Errorf("%q accepted", d)
		}
	}
}

// TestPrepareTargetPrivateParent: a parent others cannot search is left
// alone and reported (an inspection restore under /root is fine).
func TestPrepareTargetPrivateParent(t *testing.T) {
	withUmask(t, 0o077)
	base := searchableBase(t)
	priv := filepath.Join(base, "root")
	mkdirMode(t, priv, 0o700)
	target := filepath.Join(priv, "rel-restore")
	p, err := prepareTarget(target)
	if err != nil || !strings.Contains(p.warning, priv+" is not searchable by others") || len(p.created) != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	if err := p.open(); err != nil || mode(t, target) != 0o755 || mode(t, priv) != 0o700 {
		t.Fatalf("target %o, parent %o (%v)", mode(t, target), mode(t, priv), err)
	}
	if out := NextSteps(&Result{Warnings: []string{p.warning}}); !strings.Contains(out, "WARNING: "+p.warning+".\n\nNext steps") {
		t.Fatalf("next steps:\n%s", out)
	}
}

// TestOpenSambaTree: what samba-tool created under umask 077 (samba and
// state 0700, sysvol 0770) is opened for search on the way to SYSVOL;
// sysvol gets read and search only without a POSIX ACL; special bits and
// the private directory are kept; links are refused.
func TestOpenSambaTree(t *testing.T) {
	withUmask(t, 0o077)
	build := func(t *testing.T) string {
		target := searchableBase(t)
		mkdirMode(t, filepath.Join(target, "samba"), 0o700)
		mkdirMode(t, filepath.Join(target, "samba", "private"), 0o700)
		mkdirMode(t, filepath.Join(target, "samba", "state"), 0o700|os.ModeSetgid)
		mkdirMode(t, filepath.Join(target, "samba", "state", "sysvol"), 0o770)
		return target
	}
	stub := func(t *testing.T, acl bool) {
		old := hasAccessACL
		hasAccessACL = func(string) (bool, error) { return acl, nil }
		t.Cleanup(func() { hasAccessACL = old })
	}

	t.Run("no ACL", func(t *testing.T) {
		stub(t, false)
		target := build(t)
		if err := openSambaTree(target); err != nil {
			t.Fatal(err)
		}
		for rel, want := range map[string]os.FileMode{"samba": 0o711, "samba/private": 0o700,
			"samba/state": 0o711 | os.ModeSetgid, "samba/state/sysvol": 0o775} {
			if m := mode(t, filepath.Join(target, rel)); m != want {
				t.Errorf("%s: %o, want %o", rel, m, want)
			}
		}
	})
	t.Run("ACL", func(t *testing.T) {
		stub(t, true)
		target := build(t)
		if err := openSambaTree(target); err != nil {
			t.Fatal(err)
		}
		if m := mode(t, filepath.Join(target, "samba/state/sysvol")); m != 0o770 {
			t.Errorf("sysvol with an ACL changed to %o", m)
		}
	})
	t.Run("real xattr probe", func(t *testing.T) {
		// Without a stub: a directory without an ACL reads as such (or the
		// file system has none).
		target := build(t)
		if acl, err := hasAccessACL(filepath.Join(target, "samba")); err != nil || acl {
			t.Fatalf("%v %v", acl, err)
		}
	})
	for _, rel := range []string{"samba", "samba/state", "samba/state/sysvol"} {
		t.Run("link at "+rel, func(t *testing.T) {
			stub(t, false)
			target := build(t)
			p := filepath.Join(target, rel)
			moved := p + ".real"
			if err := os.Rename(p, moved); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(moved, p); err != nil {
				t.Fatal(err)
			}
			before := mode(t, moved)
			if err := openSambaTree(target); err == nil || !strings.Contains(err.Error(), "not a directory") {
				t.Fatalf("link accepted: %v", err)
			}
			if mode(t, moved) != before {
				t.Fatalf("link target changed to %o", mode(t, moved))
			}
		})
	}
}

// TestNTACLXattrWarning: user.NTACL where security.NTACL could be written
// (a host as root) is warned about; in the container image and with the
// default nothing is said.
func TestNTACLXattrWarning(t *testing.T) {
	old := capSysAdmin
	t.Cleanup(func() { capSysAdmin = old })
	for _, c := range []struct {
		x    string
		cap  bool
		warn bool
	}{{"user.NTACL", true, true}, {"user.NTACL", false, false}, {"", true, false}, {"", false, false}} {
		capSysAdmin = func() bool { return c.cap }
		w := ntaclXattrWarning(c.x)
		if (w != "") != c.warn || (c.warn && !strings.Contains(w, "any local user who can write a SYSVOL file")) {
			t.Errorf("%+v: %q", c, w)
		}
	}
	// The real probe reads this process's capabilities: an unprivileged
	// test run has no CAP_SYS_ADMIN.
	if os.Geteuid() != 0 && old() {
		t.Error("CAP_SYS_ADMIN reported for an unprivileged process")
	}
}
