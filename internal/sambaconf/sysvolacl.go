package sambaconf

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/openbasalt/samba-conductor-ad/sambatool"
)

// The sysvol NT ACLs after a restore.
//
// `samba-tool domain backup online` stores each sysvol entry's NT ACL as
// a `<path>.NTACL` member of the nested sysvol archive, read over SMB with
// the backup's credentials. The backup account holds only the replication
// rights, which do not let it read them, so conductor-backup's backups
// carry none, and `backup restore` leaves sysvol with default permissions
// (it logs a warning per entry and goes on). The ACLs that matter are
// derived from the directory: `samba-tool ntacl sysvolreset` rebuilds
// every sysvol ACL (NT ACL and the POSIX ACL Samba maps it to) from the
// group policy objects, and `samba-tool ntacl sysvolcheck` verifies them.
// ACLs set by hand on sysvol outside group policy management are not
// preserved by such a rebuild.
//
// Where Samba keeps the NT ACLs in user.NTACL (Expect.NTACLXattr, a DC
// without CAP_SYS_ADMIN), sysvolreset writes them there through Samba's
// file system layer, which follows "acl_xattr:security_acl_name". The
// check cannot be `samba-tool ntacl sysvolcheck` as is: it reads every ACL
// twice, through that layer and directly from the extended attribute, and
// the direct read is fixed to security.NTACL, which such a DC never has.
// userXattrCheck runs the same samba-tool command with that direct read
// pointed at user.NTACL, so both reads check the attribute the DC uses.

// ntaclSuffix ends the members of the nested sysvol archive that hold an
// entry's NT ACL (Samba's ntacls.backup_online).
const ntaclSuffix = ".NTACL"

// NtaclOp is `samba-tool ntacl sysvolreset|sysvolcheck --configfile=F`,
// against the restored domain's local database (no network).
type NtaclOp struct {
	// Action is "sysvolreset" or "sysvolcheck".
	Action string
	// ConfigFile is the restored, allowlisted smb.conf (absolute path).
	ConfigFile string
}

// Command implements sambatool.Operation.
func (o NtaclOp) Command() (sambatool.Command, error) {
	if o.Action != "sysvolreset" && o.Action != "sysvolcheck" {
		return sambatool.Command{}, fmt.Errorf("sambaconf: invalid ntacl action %q", o.Action)
	}
	if !pathRE.MatchString(o.ConfigFile) || filepath.Clean(o.ConfigFile) != o.ConfigFile || strings.Contains(o.ConfigFile, "..") {
		return sambatool.Command{}, fmt.Errorf("sambaconf: invalid configuration path %q", o.ConfigFile)
	}
	return sambatool.Command{Subcommand: []string{"ntacl", o.Action}, Options: []string{"--configfile=" + o.ConfigFile}}, nil
}

// Parse implements sambatool.Operation: both print nothing on success
// and exit non-zero on failure.
func (NtaclOp) Parse([]byte) (struct{}, error) { return struct{}{}, nil }

// userXattrCheck is `samba-tool ntacl sysvolcheck --configfile=ARGV1`
// with Samba's direct NT ACL read (samba.ntacls.getntacl, which takes the
// attribute name from samba.dcerpc.xattr.XATTR_NTACL_NAME when it runs)
// set to user.NTACL. It is fixed text; the only input is the
// configuration path, passed as an argument. Should a Samba version read
// the name from elsewhere, the direct read goes back to security.NTACL,
// finds nothing and the check fails: it never passes without reading
// user.NTACL.
const userXattrCheck = `import sys
from samba.dcerpc import xattr
xattr.XATTR_NTACL_NAME = "user.NTACL"
from samba.netcmd.main import samba_tool
sys.exit(samba_tool("ntacl", "sysvolcheck", "--configfile=" + sys.argv[1]))
`

// checkEnv is the checker's environment (samba-tool's, sambatool.Runner).
var checkEnv = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}

// sysvolCheckUserXattr runs userXattrCheck with the interpreter samba-tool
// runs under (its #! line), with Python's isolated mode: no environment
// variables, user site or current directory on the module path.
func sysvolCheckUserXattr(ctx context.Context, r *sambatool.Runner, configFile string) error {
	if !pathRE.MatchString(configFile) || filepath.Clean(configFile) != configFile || strings.Contains(configFile, "..") {
		return fmt.Errorf("sambaconf: invalid configuration path %q", configFile)
	}
	tool := r.Binary
	if tool == "" {
		tool = "/usr/bin/samba-tool"
	}
	py, err := ScriptInterpreter(tool)
	if err != nil {
		return err
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, py, "-I", "-c", userXattrCheck, configFile)
	cmd.Env = checkEnv
	cmd.Dir = "/"
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return &sambatool.ExitError{Command: "ntacl sysvolcheck", Code: ee.ExitCode(), Stderr: stderr.String()}
		}
		return fmt.Errorf("sambatool: ntacl sysvolcheck: %w", err)
	}
	return nil
}

// ErrSysvolACL: the restored sysvol ACLs could not be rebuilt or do not
// match what the directory says.
var ErrSysvolACL = errors.New("sysvol ACLs")

// maxACLDetail bounds samba-tool's message in an error.
const maxACLDetail = 300

// SysvolACLs makes the restored sysvol ACLs right and checks them: when
// the backup carries no NT ACLs (hadNTACLs false) it rebuilds them with
// sysvolreset first; either way sysvolcheck must pass. configFile is the
// restored smb.conf (TargetDir/etc/smb.conf, after Finalize); ntaclXattr
// is the Expect.NTACLXattr it was written with (NTACLXattrUser: the check
// reads user.NTACL, see userXattrCheck). It returns what was done, for the
// drill's report and the restore's output.
func SysvolACLs(ctx context.Context, r *sambatool.Runner, configFile string, hadNTACLs bool, ntaclXattr string) (string, error) {
	if ntaclXattr != "" && ntaclXattr != NTACLXattrUser {
		return "", fmt.Errorf("%w: invalid NT ACL attribute %q", ErrSysvolACL, ntaclXattr)
	}
	detail := "restored from the backup"
	if !hadNTACLs {
		detail = "rebuilt from the directory (the backup carries no NT ACLs)"
		if _, err := sambatool.Run(ctx, r, NtaclOp{Action: "sysvolreset", ConfigFile: configFile}); err != nil {
			return detail, fmt.Errorf("%w: sysvolreset failed: %s", ErrSysvolACL, short(err))
		}
	}
	if ntaclXattr == NTACLXattrUser {
		if err := sysvolCheckUserXattr(ctx, r, configFile); err != nil {
			return detail, fmt.Errorf("%w %s, but sysvolcheck (on %s) failed: %s", ErrSysvolACL, detail, NTACLXattrUser, short(err))
		}
		return detail + "; sysvolcheck passed (on " + NTACLXattrUser + ")", nil
	}
	if _, err := sambatool.Run(ctx, r, NtaclOp{Action: "sysvolcheck", ConfigFile: configFile}); err != nil {
		return detail, fmt.Errorf("%w %s, but sysvolcheck failed: %s", ErrSysvolACL, detail, short(err))
	}
	return detail + "; sysvolcheck passed", nil
}

// short is an error's message, bounded.
func short(err error) string {
	m := strings.Join(strings.Fields(err.Error()), " ")
	if len(m) > maxACLDetail {
		m = m[:maxACLDetail] + "..."
	}
	return m
}

// ScriptInterpreter reads a script's #! line: "/usr/bin/python3" or
// "/usr/bin/env python3" (looked up in /usr/local/bin, /usr/bin and /bin).
func ScriptInterpreter(script string) (string, error) {
	f, err := os.Open(script)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("%s: %w", script, err)
	}
	if !strings.HasPrefix(line, "#!") {
		return "", fmt.Errorf("%s has no #! line", script)
	}
	f2 := strings.Fields(strings.TrimPrefix(line, "#!"))
	if len(f2) == 0 {
		return "", fmt.Errorf("%s: empty #! line", script)
	}
	interp := f2[0]
	if filepath.Base(interp) == "env" {
		var name string
		for _, a := range f2[1:] {
			if !strings.HasPrefix(a, "-") {
				name = a
				break
			}
		}
		if name == "" || strings.Contains(name, "/") {
			return "", fmt.Errorf("%s: unreadable #! line %q", script, strings.TrimSpace(line))
		}
		for _, dir := range []string{"/usr/local/bin", "/usr/bin", "/bin"} {
			p := filepath.Join(dir, name)
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
				return p, nil
			}
		}
		return "", fmt.Errorf("%s: %s not found", script, name)
	}
	if !filepath.IsAbs(interp) {
		return "", fmt.Errorf("%s: relative interpreter %q", script, interp)
	}
	return interp, nil
}
