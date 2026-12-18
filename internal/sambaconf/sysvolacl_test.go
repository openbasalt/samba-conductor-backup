package sambaconf

import (
	"archive/tar"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openbasalt/samba-conductor-ad/sambatool"
)

// TestScanBackupSysvolNTACLs: a sysvol archive with `.NTACL` members
// carries the NT ACLs; one without (an online backup by the
// least-privilege account) does not, and Prepare passes that on.
func TestScanBackupSysvolNTACLs(t *testing.T) {
	info, err := ScanBackupInfo(writeBackup(t, tarBytes(t, goodMembers(), true)))
	if err != nil || !info.SysvolNTACLs {
		t.Fatalf("with NT ACLs: %+v %v", info, err)
	}
	ms := goodMembers()
	for i := range ms {
		if ms[i].children != nil {
			ms[i].children = []member{{name: "lab.test", typ: tar.TypeDir}, {name: "lab.test/Policies", typ: tar.TypeDir},
				{name: "lab.test/scripts/logon.cmd", typ: tar.TypeReg, body: "echo"}}
		}
	}
	p := writeBackup(t, tarBytes(t, ms, true))
	if info, err = ScanBackupInfo(p); err != nil || info.SysvolNTACLs {
		t.Fatalf("without NT ACLs: %+v %v", info, err)
	}
	e, err := Prepare(p, filepath.Join(t.TempDir(), "c"), "drill", "lab.test", "/var/lib/x/restore", "")
	if err != nil || e.SysvolNTACLs {
		t.Fatalf("prepare: %+v %v", e, err)
	}
}

func TestNtaclOp(t *testing.T) {
	c, err := NtaclOp{Action: "sysvolreset", ConfigFile: "/var/lib/x/restore/etc/smb.conf"}.Command()
	if err != nil || strings.Join(c.Subcommand, " ") != "ntacl sysvolreset" || len(c.Options) != 1 ||
		c.Options[0] != "--configfile=/var/lib/x/restore/etc/smb.conf" || len(c.Args) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
	for _, o := range []NtaclOp{
		{Action: "set", ConfigFile: "/x/smb.conf"},
		{Action: "sysvolcheck", ConfigFile: "smb.conf"},
		{Action: "sysvolcheck", ConfigFile: "/x/../etc/smb.conf"},
		{Action: "sysvolcheck", ConfigFile: "/x/smb.conf --use-ntvfs"},
	} {
		if _, err := o.Command(); err == nil {
			t.Errorf("%+v accepted", o)
		}
	}
}

// fakeSambaTool writes a samba-tool stand-in that records its arguments
// in calls and fails the subcommand named in fail (if any).
func fakeSambaTool(t *testing.T, fail string) (bin, calls string) {
	t.Helper()
	dir := t.TempDir()
	calls = filepath.Join(dir, "calls")
	bin = filepath.Join(dir, "samba-tool")
	script := "#!/bin/sh\necho \"$*\" >> " + calls + "\n"
	if fail != "" {
		script += "[ \"$2\" = " + fail + " ] && { echo 'ERROR: ACL mismatch on lab.test/Policies' >&2; exit 255; }\n"
	}
	script += "exit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, calls
}

func TestSysvolACLs(t *testing.T) {
	const conf = "/var/lib/x/restore/etc/smb.conf"
	for _, c := range []struct {
		name       string
		hadNTACLs  bool
		fail       string
		wantCalls  []string
		wantErr    string
		wantDetail string
	}{
		{"rebuilt", false, "", []string{"ntacl sysvolreset", "ntacl sysvolcheck"}, "", "rebuilt from the directory"},
		{"restored", true, "", []string{"ntacl sysvolcheck"}, "", "restored from the backup"},
		{"reset fails", false, "sysvolreset", []string{"ntacl sysvolreset"}, "sysvolreset failed", ""},
		{"check fails", false, "sysvolcheck", []string{"ntacl sysvolreset", "ntacl sysvolcheck"}, "sysvolcheck failed", ""},
		{"check fails on restored", true, "sysvolcheck", []string{"ntacl sysvolcheck"}, "sysvolcheck failed", ""},
	} {
		bin, calls := fakeSambaTool(t, c.fail)
		r := &sambatool.Runner{Binary: bin, Credentials: sambatool.LocalSystem{}}
		detail, err := SysvolACLs(context.Background(), r, conf, c.hadNTACLs, "")
		b, _ := os.ReadFile(calls)
		var got []string
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if !strings.HasSuffix(l, " --configfile="+conf) {
				t.Errorf("%s: call %q", c.name, l)
			}
			got = append(got, strings.TrimSuffix(l, " --configfile="+conf))
		}
		if strings.Join(got, ";") != strings.Join(c.wantCalls, ";") {
			t.Errorf("%s: calls %q", c.name, got)
		}
		if c.wantErr != "" {
			if err == nil || !errors.Is(err, ErrSysvolACL) || !strings.Contains(err.Error(), c.wantErr) ||
				!strings.Contains(err.Error(), "ACL mismatch") {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err != nil || !strings.HasPrefix(detail, c.wantDetail) || !strings.HasSuffix(detail, "sysvolcheck passed") {
			t.Errorf("%s: %q %v", c.name, detail, err)
		}
	}
}

// fakePython writes a stand-in for the interpreter on samba-tool's #! line
// and a samba-tool that names it: run as samba-tool it records
// "samba-tool ARGS"; run as the user.NTACL check (-I -c CODE CONF) it
// records "check CONF", keeps CODE in code and fails when fail is "check".
// fail "sysvolreset" fails that samba-tool subcommand.
func fakePython(t *testing.T, fail string) (bin, calls, code string) {
	t.Helper()
	dir := t.TempDir()
	calls, code = filepath.Join(dir, "calls"), filepath.Join(dir, "code")
	py := filepath.Join(dir, "python3")
	script := "#!/bin/sh\nif [ \"$1\" = -I ]; then\n" +
		"  [ \"$2\" = -c ] || exit 2\n  printf '%s' \"$3\" > " + code + "\n  echo \"check $4 $#\" >> " + calls + "\n"
	if fail == "check" {
		script += "  echo 'ProvisioningError: ACL on GPO file lab.test/Policies/x does not match' >&2; exit 255\n"
	}
	script += "  exit 0\nfi\nshift\necho \"samba-tool $*\" >> " + calls + "\n"
	if fail == "sysvolreset" {
		script += "[ \"$2\" = sysvolreset ] && { echo 'set_nt_acl_conn: fset_nt_acl returned NT_STATUS_ACCESS_DENIED' >&2; exit 255; }\n"
	}
	script += "exit 0\n"
	if err := os.WriteFile(py, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	bin = filepath.Join(dir, "samba-tool")
	if err := os.WriteFile(bin, []byte("#!"+py+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, calls, code
}

// TestSysvolACLsUserXattr: on a DC that keeps NT ACLs in user.NTACL the
// rebuild is the same samba-tool sysvolreset (the configuration names the
// attribute) and the check is Samba's sysvolcheck run with its direct read
// pointed at user.NTACL, never plain sysvolcheck (which reads
// security.NTACL and cannot pass there).
func TestSysvolACLsUserXattr(t *testing.T) {
	const conf = "/var/lib/x/restore/etc/smb.conf"
	const reset = "samba-tool ntacl sysvolreset --configfile=" + conf
	const check = "check " + conf + " 4"
	for _, c := range []struct {
		name       string
		hadNTACLs  bool
		fail       string
		wantCalls  []string
		wantErr    string
		wantDetail string
	}{
		{"rebuilt", false, "", []string{reset, check}, "", "rebuilt from the directory"},
		{"restored", true, "", []string{check}, "", "restored from the backup"},
		{"reset fails", false, "sysvolreset", []string{reset}, "sysvolreset failed: sambatool: ntacl sysvolreset exited 255: set_nt_acl_conn", ""},
		{"check fails", false, "check", []string{reset, check}, "sysvolcheck (on user.NTACL) failed: sambatool: ntacl sysvolcheck exited 255: ProvisioningError", ""},
	} {
		bin, calls, code := fakePython(t, c.fail)
		r := &sambatool.Runner{Binary: bin, Credentials: sambatool.LocalSystem{}}
		detail, err := SysvolACLs(context.Background(), r, conf, c.hadNTACLs, NTACLXattrUser)
		b, _ := os.ReadFile(calls)
		if got := strings.Split(strings.TrimSpace(string(b)), "\n"); strings.Join(got, ";") != strings.Join(c.wantCalls, ";") {
			t.Errorf("%s: calls %q", c.name, got)
		}
		if c.wantErr != "" {
			if err == nil || !errors.Is(err, ErrSysvolACL) || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err != nil || !strings.HasPrefix(detail, c.wantDetail) || !strings.HasSuffix(detail, "sysvolcheck passed (on user.NTACL)") {
			t.Errorf("%s: %q %v", c.name, detail, err)
		}
		if got, _ := os.ReadFile(code); string(got) != userXattrCheck {
			t.Errorf("%s: check code %q", c.name, got)
		}
	}
	// The check's code: fixed text that sets the direct read's attribute
	// to user.NTACL before samba-tool's sysvolcheck runs, the configuration
	// as its only input.
	for _, want := range []string{
		"from samba.dcerpc import xattr\nxattr.XATTR_NTACL_NAME = \"" + NTACLXattrUser + "\"\n",
		"samba_tool(\"ntacl\", \"sysvolcheck\", \"--configfile=\" + sys.argv[1])",
	} {
		if !strings.Contains(userXattrCheck, want) {
			t.Errorf("check code lacks %q", want)
		}
	}
	if strings.Index(userXattrCheck, "XATTR_NTACL_NAME =") > strings.Index(userXattrCheck, "samba_tool(") {
		t.Error("the attribute is set after samba-tool runs")
	}
	// Anything but the two values, and an unsafe configuration path, stop
	// before anything runs.
	bin, calls, _ := fakePython(t, "")
	r := &sambatool.Runner{Binary: bin, Credentials: sambatool.LocalSystem{}}
	for _, x := range []string{"security.NTACL", "user.ntacl", "trusted.NTACL"} {
		if _, err := SysvolACLs(context.Background(), r, conf, true, x); err == nil || !errors.Is(err, ErrSysvolACL) {
			t.Errorf("%q: %v", x, err)
		}
	}
	for _, p := range []string{"smb.conf", "/x/../etc/smb.conf", "/x/smb.conf; id", "/x/%U.conf"} {
		if _, err := SysvolACLs(context.Background(), r, p, true, NTACLXattrUser); err == nil {
			t.Errorf("config path %q accepted", p)
		}
	}
	if b, _ := os.ReadFile(calls); len(b) != 0 {
		t.Errorf("ran: %q", b)
	}
}
