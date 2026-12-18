package restore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// The restored DC serves SYSVOL and NETLOGON from TARGET/samba/state/sysvol,
// and Samba opens those files as the connecting user: every directory on
// the way must be searchable by every user, or domain users and computers
// are refused every group policy file (Access Denied) while administrators
// are not. The restore does not rely on the process umask for that:
//
//   - directories it creates for --target (the target and missing parents)
//     are created 0700 and opened to 0755 only once the restore succeeded;
//   - an existing target must already be searchable by others and must not
//     be writable by group or others; it is never changed;
//   - an existing parent that others cannot search is reported (the tree
//     restored there is fine to inspect, not to serve);
//   - after the restore, TARGET/samba and TARGET/samba/state (which
//     samba-tool creates under the umask) get search for group and others,
//     and so does read for state/sysvol when it carries no POSIX ACL (with
//     one, Samba's ACL decides).
//
// What must stay private keeps its own mode: the work directory, the
// backup's host files (TARGET/files), conductor's database
// (TARGET/conductor) and Samba's private directory.

// targetPlan is what prepareTarget found and did.
type targetPlan struct {
	// created are the directories this run created, outermost first.
	created []string
	// warning: an existing parent others cannot search.
	warning string
}

// prepareTarget checks --target and creates what is missing of it (0700).
func prepareTarget(target string) (targetPlan, error) {
	var p targetPlan
	if !filepath.IsAbs(target) || filepath.Clean(target) != target || target == "/" {
		return p, errors.New("--target must be a clean absolute path")
	}
	cur := "/"
	parts := strings.Split(strings.TrimPrefix(target, "/"), "/")
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		last := i == len(parts)-1
		var st os.FileInfo
		var err error
		if last {
			st, err = os.Lstat(cur)
		} else {
			// Parents may be symbolic links (/home on some systems); what
			// counts is the directory they lead to.
			st, err = os.Stat(cur)
		}
		if errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(cur, 0o700); err != nil {
				return p, err
			}
			p.created = append(p.created, cur)
			continue
		}
		if err != nil {
			return p, err
		}
		if !st.IsDir() {
			return p, fmt.Errorf("--target: %s is not a directory", cur)
		}
		perm := st.Mode().Perm()
		if last {
			if perm&0o022 != 0 {
				return p, fmt.Errorf("--target %s is writable by group or others (mode %04o): use a directory only root can write", cur, perm)
			}
			if perm&0o001 == 0 {
				return p, fmt.Errorf("--target %s is not searchable by others (mode %04o): the restored DC serves SYSVOL from it as the "+
					"connecting user, so domain users would be refused every group policy file. Give a new directory (the restore "+
					"creates it), or allow search (chmod o+x %s) first", cur, perm, cur)
			}
			continue
		}
		if perm&0o001 == 0 && p.warning == "" {
			p.warning = fmt.Sprintf("%s is not searchable by others (mode %04o): a DC serving the restored tree from %s would refuse "+
				"domain users every group policy file. Inspect it there, but move it, or allow search on %s, before Samba serves it", cur, perm, target, cur)
		}
	}
	return p, nil
}

// open makes the directories this run created searchable and readable by
// every user (0755), through descriptors that never follow a link.
func (p targetPlan) open() error {
	for _, d := range p.created {
		if err := chmodDir(d, func(os.FileMode) os.FileMode { return 0o755 }); err != nil {
			return err
		}
	}
	return nil
}

// openSambaTree opens the restored tree's way to SYSVOL: search for group
// and others on TARGET/samba and TARGET/samba/state, and search and read on
// TARGET/samba/state/sysvol when it has no POSIX ACL. Other bits (special
// bits included) are kept; a symbolic link at any of them is refused.
func openSambaTree(target string) error {
	samba := filepath.Join(target, "samba")
	state := filepath.Join(samba, "state")
	sysvol := filepath.Join(state, "sysvol")
	for _, d := range []string{samba, state} {
		if err := chmodDir(d, func(m os.FileMode) os.FileMode { return m | 0o011 }); err != nil {
			return err
		}
	}
	acl, err := hasAccessACL(sysvol)
	if err != nil {
		return err
	}
	if acl {
		return nil
	}
	return chmodDir(sysvol, func(m os.FileMode) os.FileMode { return m | 0o055 })
}

// chmodDir sets the mode of directory d (opened with O_NOFOLLOW, so a
// symbolic link there is refused) to mode(current mode).
func chmodDir(d string, mode func(os.FileMode) os.FileMode) error {
	f, err := os.OpenFile(d, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return fmt.Errorf("%s is not a directory (a symbolic link?)", d)
		}
		return err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	cur := st.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
	want := mode(cur)
	if want == cur {
		return nil
	}
	return f.Chmod(want)
}

// hasAccessACL reports whether directory d (not followed when it is a
// symbolic link) carries a POSIX access ACL.
var hasAccessACL = func(d string) (bool, error) {
	_, err := unix.Lgetxattr(d, "system.posix_acl_access", nil)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, unix.ENODATA), errors.Is(err, unix.EOPNOTSUPP):
		return false, nil
	}
	return false, fmt.Errorf("%s: %w", d, err)
}
