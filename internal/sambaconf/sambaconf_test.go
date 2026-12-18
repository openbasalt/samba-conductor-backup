package sambaconf

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openbasalt/samba-conductor-ad/sambatool"
)

var lab = Expect{NetbiosName: "DRILL", Workgroup: "LAB", Realm: "LAB.TEST", TargetDir: "/var/lib/conductor-backup-drill/d1/restore"}

// restored is what samba-tool's make_smbconf writes after a restore.
const restored = `[globals]
	netbios name = DRILL
	workgroup = LAB
	realm = LAB.TEST
	server role = active directory domain controller
	private dir = /var/lib/conductor-backup-drill/d1/restore/private
	lock dir = /var/lib/conductor-backup-drill/d1/restore
	state directory = /var/lib/conductor-backup-drill/d1/restore/state
	cache directory = /var/lib/conductor-backup-drill/d1/restore/cache
	binddns dir = /var/lib/conductor-backup-drill/d1/restore/bind-dns

[sysvol]
	path = /var/lib/conductor-backup-drill/d1/restore/state/sysvol
	read only = no

[netlogon]
	path = /var/lib/conductor-backup-drill/d1/restore/state/sysvol/lab.test/scripts
	read only = no
`

func refused(t *testing.T, err error) {
	t.Helper()
	var r *RefusedError
	if !errors.As(err, &r) {
		t.Fatalf("want a refusal, got %v", err)
	}
}

func TestSanitizeRestored(t *testing.T) {
	out, rep, err := Sanitize([]byte(restored), lab)
	if err != nil || len(rep.Dropped) != 0 {
		t.Fatalf("make_smbconf output: %v %v", err, rep.Dropped)
	}
	gen, _ := Generate(lab)
	if !bytes.Equal(out, gen) {
		t.Fatalf("not canonical:\n%s", out)
	}
	// The canonical form passes again unchanged.
	if again, _, err := Sanitize(out, lab); err != nil || !bytes.Equal(again, out) {
		t.Fatalf("canonical form: %v", err)
	}
}

// TestSanitizeDropsHostile: every parameter outside the allowlist goes,
// whatever it does; the output is the allowlist only.
func TestSanitizeDropsHostile(t *testing.T) {
	hostile := strings.Replace(restored, "\tbinddns dir", `	dns update command = /bin/sh -c 'id > /tmp/pwned'
	samba kcc command = /bin/sh
	spn update command = /bin/sh
	nsupdate command = /bin/sh
	check password script = /bin/sh
	add user script = /bin/sh
	panic action = /bin/sh
	log file = /etc/cron.d/x
	vfs objects = /tmp/evil.so
	server services = +smb
	idmap_ldb:use rfc2307 = yes
	binddns dir`, 1) + `
[evil]
	path = /
	read only = no
	root preexec = /bin/sh
	writeable = yes

[homes]
	magic script = x
`
	hostile = strings.Replace(hostile, "[netlogon]", "[sysvol]\n\troot preexec = x\n\n[netlogon]\n\tpreexec = /bin/sh", 1)
	// The second [sysvol] above is a duplicate: refused.
	if _, _, err := Sanitize([]byte(hostile), lab); err == nil {
		t.Fatal("duplicate [sysvol] accepted")
	}
	hostile = strings.Replace(hostile, "[sysvol]\n\troot preexec = x\n\n", "", 1)
	out, rep, err := Sanitize([]byte(hostile), lab)
	if err != nil {
		t.Fatal(err)
	}
	gen, _ := Generate(lab)
	if !bytes.Equal(out, gen) {
		t.Fatalf("hostile parameters survived:\n%s", out)
	}
	for _, want := range []string{"global: dns update command", "global: vfs objects", "global: panic action", "[evil]", "[homes]", "netlogon: preexec"} {
		found := false
		for _, d := range rep.Dropped {
			found = found || d == want
		}
		if !found {
			t.Errorf("%q not reported as dropped: %v", want, rep.Dropped)
		}
	}
}

// TestRefusedClasses: constructs that pull configuration from elsewhere
// refuse the file, in any section and any spelling.
func TestRefusedClasses(t *testing.T) {
	for _, extra := range []string{
		"include = /etc/samba/evil.conf",
		"include = registry",
		"In Clude = /x",
		"config backend = registry",
		"CONFIG  BACKEND = registry",
		"config file = /tmp/other.conf",
		"registry shares = yes",
		// A continuation line cannot hide one.
		"inc\\\nlude = /x",
	} {
		for _, where := range []string{"[globals]", "[sysvol]"} {
			conf := strings.Replace(restored, where, where+"\n\t"+extra, 1)
			_, _, err := Sanitize([]byte(conf), lab)
			refused(t, err)
			if _, err := FromBackup([]byte(conf), "LAB.TEST"); err == nil {
				t.Errorf("FromBackup accepted %q in %s", extra, where)
			}
		}
	}
	// Binary content.
	_, _, err := Sanitize([]byte("[global]\n\x00"), lab)
	refused(t, err)
}

// TestRefusedValues: allowlisted parameters must carry the expected value;
// paths are confined to the target directory.
func TestRefusedValues(t *testing.T) {
	for _, c := range []struct{ old, new string }{
		{"\tpath = /var/lib/conductor-backup-drill/d1/restore/state/sysvol\n", "\tpath = /etc\n"},
		{"\tpath = /var/lib/conductor-backup-drill/d1/restore/state/sysvol\n", "\tpath = /var/lib/conductor-backup-drill/d1/restore/state/sysvol/../../../..\n"},
		{"\tpath = /var/lib/conductor-backup-drill/d1/restore/state/sysvol\n", "\tpath = /var/lib/conductor-backup-drill/d1/restore/state/%U\n"},
		{"private dir = /var/lib/conductor-backup-drill/d1/restore/private", "private dir = /etc/conductor-backup/credentials"},
		{"lock dir = /var/lib/conductor-backup-drill/d1/restore\n", "lock dir = /var/lib/conductor-backup-drill/d1/restore\n\tlock directory = /tmp\n"},
		{"netbios name = DRILL", "netbios name = DC1"},
		{"realm = LAB.TEST", "realm = EVIL.TEST"},
		{"server role = active directory domain controller", "server role = standalone server"},
		{"[sysvol]\n\tpath = /var/lib/conductor-backup-drill/d1/restore/state/sysvol\n\tread only = no", "[sysvol]\n\tpath = /var/lib/conductor-backup-drill/d1/restore/state/sysvol\n\tread only = no\n\twriteable = no"},
		{"\tread only = no\n\n[netlogon]", "\tread only = yes\n\n[netlogon]"},
		// Missing parameters and sections.
		{"\tcache directory = /var/lib/conductor-backup-drill/d1/restore/cache\n", ""},
		{"[netlogon]", "[other]"},
	} {
		conf := strings.Replace(restored, c.old, c.new, 1)
		if conf == restored {
			t.Fatalf("case %q does not apply", c.old)
		}
		_, _, err := Sanitize([]byte(conf), lab)
		refused(t, err)
	}
}

func TestFromBackup(t *testing.T) {
	dc := "# Global parameters\n[global]\n\tnetbios name = DC1\n\trealm = lab.test\n\tworkgroup = lab\n\tdns update command = /bin/sh\n"
	bc, err := FromBackup([]byte(dc), "LAB.TEST")
	if err != nil || bc.Workgroup != "LAB" || bc.FunctionalLevel != "" {
		t.Fatalf("from backup %+v %v", bc, err)
	}
	// The functional level is carried over (Samba refuses to start a
	// 2012+ domain without it), in canonical spelling.
	for in, want := range map[string]string{"2016": "2016", "2012_r2": "2012_R2", "2008_R2": "2008_R2", "2012": "2012"} {
		bc, err := FromBackup([]byte(dc+"\tad dc functional level = "+in+"\n"), "LAB.TEST")
		if err != nil || bc.FunctionalLevel != want {
			t.Errorf("functional level %q: %+v %v", in, bc, err)
		}
	}
	for _, bad := range []string{
		strings.Replace(dc, "lab.test", "other.test", 1),
		strings.Replace(dc, "workgroup = lab", "workgroup = %D", 1),
		strings.Replace(dc, "workgroup = lab", "workgroup = A B", 1),
		strings.Replace(dc, "\tworkgroup = lab\n", "", 1),
		dc + "\tad dc functional level = 2016 /etc/hostname\n",
		dc + "\tad dc functional level = %D\n",
		dc + "\tad dc functional level = 2003\n",
		dc + "\tad dc functional level = \n",
	} {
		if _, err := FromBackup([]byte(bad), "LAB.TEST"); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

// TestFunctionalLevel: a 2016 domain's restored smb.conf keeps "ad dc
// functional level" (samba-tool's make_smbconf dumps it from the generated
// configuration it loaded); without it Samba refuses to start ("maps to 4,
// which is less than the domain functional level of 7").
func TestFunctionalLevel(t *testing.T) {
	e := lab
	e.FunctionalLevel = "2016"
	gen, err := Generate(e)
	if err != nil || !strings.Contains(string(gen), "\tad dc functional level = 2016\n") {
		t.Fatalf("generated (%v):\n%s", err, gen)
	}
	dumped := strings.Replace(restored, "\tbinddns dir", "\tad dc functional level = 2016\n\tbinddns dir", 1)
	out, rep, err := Sanitize([]byte(dumped), e)
	if err != nil || len(rep.Dropped) != 0 || !bytes.Equal(out, gen) {
		t.Fatalf("restored with the level: %v %v\n%s", err, rep.Dropped, out)
	}
	// Missing or different: refused (the domain would not start, or would
	// start at a level the backup did not have).
	for _, conf := range []string{restored, strings.Replace(dumped, "= 2016", "= 2012", 1)} {
		_, _, err := Sanitize([]byte(conf), e)
		refused(t, err)
	}
	// Without a level in the backup, the parameter is not allowlisted.
	_, rep, err = Sanitize([]byte(dumped), lab)
	if err != nil || len(rep.Dropped) != 1 || rep.Dropped[0] != "global: ad dc functional level" {
		t.Fatalf("no level expected: %v %v", rep.Dropped, err)
	}
}

// TestParseNTACLXattr: --ntacl-xattr takes exactly Samba's default or
// user.NTACL; nothing else, in no other spelling, reaches the allowlist.
func TestParseNTACLXattr(t *testing.T) {
	for in, want := range map[string]string{"": "", "security.NTACL": "", "user.NTACL": NTACLXattrUser} {
		if got, err := ParseNTACLXattr(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"user.ntacl", "USER.NTACL", "user.NTACL ", " user.NTACL", "security.ntacl", "trusted.NTACL",
		"user.NTACL2", "user.NTACL\n", "user.NTACL\ninclude = /etc/x", "user.NTACL;x", "user.NTACL # x", "user", "NTACL", "user.*",
		"user.NTACL\x00", "%U.NTACL"} {
		if got, err := ParseNTACLXattr(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

// TestNTACLXattr: with user.NTACL asked for, the generated configuration
// carries that one more line, the restored one must carry it with exactly
// that value, and the canonical form keeps it. Without it nothing changes.
func TestNTACLXattr(t *testing.T) {
	const line = "\tacl_xattr:security_acl_name = user.NTACL\n"
	gen, err := Generate(lab)
	if err != nil || strings.Contains(string(gen), "acl_xattr") {
		t.Fatalf("default (%v):\n%s", err, gen)
	}
	e := lab
	e.NTACLXattr = NTACLXattrUser
	genU, err := Generate(e)
	if err != nil || string(genU) != strings.Replace(string(gen), "\n\n[sysvol]", "\n"+line+"\n[sysvol]", 1) {
		t.Fatalf("user.NTACL (%v):\n%s", err, genU)
	}
	// What samba-tool writes after restoring with that configuration (it
	// dumps the loaded [global] parameters, in its own order and spelling).
	dumped := `# Global parameters
[global]
	binddns dir = /var/lib/conductor-backup-drill/d1/restore/bind-dns
	cache directory = /var/lib/conductor-backup-drill/d1/restore/cache
	lock directory = /var/lib/conductor-backup-drill/d1/restore
	netbios name = DRILL
	private dir = /var/lib/conductor-backup-drill/d1/restore/private
	realm = LAB.TEST
	server role = active directory domain controller
	state directory = /var/lib/conductor-backup-drill/d1/restore/state
	workgroup = LAB
	acl_xattr:security_acl_name = user.NTACL

[sysvol]
	path = /var/lib/conductor-backup-drill/d1/restore/state/sysvol
	read only = No

[netlogon]
	path = /var/lib/conductor-backup-drill/d1/restore/state/sysvol/lab.test/scripts
	read only = No
`
	out, rep, err := Sanitize([]byte(dumped), e)
	if err != nil || len(rep.Dropped) != 0 || !bytes.Equal(out, genU) {
		t.Fatalf("restored with user.NTACL: %v %v\n%s", err, rep.Dropped, out)
	}
	if again, _, err := Sanitize(out, e); err != nil || !bytes.Equal(again, out) {
		t.Fatalf("canonical form: %v", err)
	}
	// Spelled with other spacing and case in the name: the same parameter.
	spaced := strings.Replace(dumped, "acl_xattr:security_acl_name =", "ACL_XATTR : Security_ACL_Name =", 1)
	if out, _, err := Sanitize([]byte(spaced), e); err != nil || !bytes.Equal(out, genU) {
		t.Fatalf("spelling: %v", err)
	}
	// Missing, another value or another case: refused.
	for _, conf := range []string{
		restored,
		strings.Replace(dumped, "= user.NTACL", "= security.NTACL", 1),
		strings.Replace(dumped, "= user.NTACL", "= user.ntacl", 1),
		strings.Replace(dumped, "= user.NTACL", "= trusted.NTACL", 1),
		strings.Replace(dumped, "= user.NTACL", "= user.NTACL /etc/hostname", 1),
		strings.Replace(dumped, "= user.NTACL", "= %U", 1),
		// Last one wins in Samba: a second, different line is refused too.
		strings.Replace(dumped, "\n\n[sysvol]", "\n\tacl_xattr:security_acl_name = security.NTACL\n\n[sysvol]", 1),
	} {
		_, _, err := Sanitize([]byte(conf), e)
		refused(t, err)
	}
	// Not asked for: the line is not on the allowlist and is dropped, and
	// so is it in a share section even when asked for.
	out, rep, err = Sanitize([]byte(dumped), lab)
	if err != nil || len(rep.Dropped) != 1 || rep.Dropped[0] != "global: acl_xattr:security_acl_name" || !bytes.Equal(out, gen) {
		t.Fatalf("not asked for: %v %v\n%s", err, rep.Dropped, out)
	}
	inShare := strings.Replace(dumped, "\tread only = No\n\n[netlogon]", "\tread only = No\n\tacl_xattr:security_acl_name = user.NTACL\n\n[netlogon]", 1)
	out, rep, err = Sanitize([]byte(inShare), e)
	if err != nil || len(rep.Dropped) != 1 || rep.Dropped[0] != "sysvol: acl_xattr:security_acl_name" || !bytes.Equal(out, genU) {
		t.Fatalf("in [sysvol]: %v %v\n%s", err, rep.Dropped, out)
	}
}

func TestExpectValidate(t *testing.T) {
	for _, e := range []Expect{
		{NetbiosName: "DRILL", Workgroup: "LAB", Realm: "LAB.TEST", TargetDir: "/t", FunctionalLevel: "2016\ninclude = /etc/hostname"},
		{NetbiosName: "DRILL", Workgroup: "LAB", Realm: "LAB.TEST", TargetDir: "/t", FunctionalLevel: "2003"},
		{NetbiosName: "-X", Workgroup: "LAB", Realm: "LAB.TEST", TargetDir: "/t"},
		{NetbiosName: "DRILL", Workgroup: "LAB", Realm: "LAB", TargetDir: "/t"},
		{NetbiosName: "DRILL", Workgroup: "LAB", Realm: "LAB.TEST", TargetDir: "t"},
		{NetbiosName: "DRILL", Workgroup: "LAB", Realm: "LAB.TEST", TargetDir: "/t/../x"},
		{NetbiosName: "DRILL", Workgroup: "LAB", Realm: "LAB.TEST", TargetDir: "/t x"},
		{NetbiosName: "DRILL", Workgroup: "LAB", Realm: "LAB.TEST", TargetDir: "/t", NTACLXattr: "security.NTACL"},
		{NetbiosName: "DRILL", Workgroup: "LAB", Realm: "LAB.TEST", TargetDir: "/t", NTACLXattr: "user.ntacl"},
		{NetbiosName: "DRILL", Workgroup: "LAB", Realm: "LAB.TEST", TargetDir: "/t", NTACLXattr: "user.NTACL\ninclude = /etc/x"},
	} {
		if _, err := Generate(e); err == nil {
			t.Errorf("%+v accepted", e)
		}
	}
}

func TestRestoreOp(t *testing.T) {
	op := RestoreOp{DomainBackupRestore: sambatool.DomainBackupRestore{BackupFile: "/w/x/samba.tar.bz2", TargetDir: "/w/restore", NewServerName: "DRILL"},
		ConfigFile: "/w/restore-smb.conf"}
	got, err := sambatool.Preview(&sambatool.Runner{}, op)
	if err != nil || got != "samba-tool domain backup restore --backup-file=/w/x/samba.tar.bz2 --targetdir=/w/restore --newservername=DRILL --configfile=/w/restore-smb.conf" {
		t.Fatalf("%q %v", got, err)
	}
	for _, p := range []string{"", "rel", "/a/../b", "/a b", "/a\n"} {
		op.ConfigFile = p
		if _, err := op.Command(); err == nil {
			t.Errorf("config path %q accepted", p)
		}
	}
}

// ---- backup file scan ----

type member struct {
	name     string
	typ      byte
	body     string
	link     string
	mode     int64
	children []member // a nested sysvol.tar.gz
}

func tarBytes(t *testing.T, ms []member, gz bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w *gzip.Writer
	tw := tar.NewWriter(&buf)
	if gz {
		w = gzip.NewWriter(&buf)
		tw = tar.NewWriter(w)
	}
	for _, m := range ms {
		body := []byte(m.body)
		if m.children != nil {
			body = tarBytes(t, m.children, true)
		}
		mode := m.mode
		if mode == 0 {
			mode = 0o644
		}
		h := &tar.Header{Name: m.name, Typeflag: m.typ, Mode: mode, Linkname: m.link}
		if m.typ == tar.TypeReg {
			h.Size = int64(len(body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if m.typ == tar.TypeReg {
			_, _ = tw.Write(body)
		}
	}
	_ = tw.Close()
	if w != nil {
		_ = w.Close()
	}
	return buf.Bytes()
}

const backupConf = "[global]\n\tnetbios name = DC1\n\trealm = LAB.TEST\n\tworkgroup = LAB\n"

func goodMembers() []member {
	return []member{
		{name: "./", typ: tar.TypeDir},
		{name: "./etc", typ: tar.TypeDir},
		{name: "./etc/smb.conf", typ: tar.TypeReg, body: backupConf},
		{name: "./private", typ: tar.TypeDir},
		{name: "./private/sam.ldb", typ: tar.TypeReg, body: "ldb"},
		{name: "./sysvol.tar.gz", typ: tar.TypeReg, children: []member{
			{name: "lab.test", typ: tar.TypeDir}, {name: "lab.test/Policies", typ: tar.TypeDir},
			{name: "lab.test/Policies.NTACL", typ: tar.TypeReg, body: "O:BA"}}},
		{name: "./backup.txt", typ: tar.TypeReg, body: "backup"},
	}
}

func writeBackup(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "samba-backup.tar")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScanBackup(t *testing.T) {
	for _, gz := range []bool{false, true} {
		conf, err := ScanBackup(writeBackup(t, tarBytes(t, goodMembers(), gz)))
		if err != nil || string(conf) != backupConf {
			t.Fatalf("gzip=%v: %q %v", gz, conf, err)
		}
	}
	// bzip2, as samba-tool writes it (when the bzip2 tool is there).
	if bz, err := exec.LookPath("bzip2"); err == nil {
		p := writeBackup(t, tarBytes(t, goodMembers(), false))
		if out, err := exec.Command(bz, "-k", p).CombinedOutput(); err != nil {
			t.Fatalf("bzip2: %v %s", err, out)
		}
		if conf, err := ScanBackup(p + ".bz2"); err != nil || string(conf) != backupConf {
			t.Fatalf("bzip2: %v", err)
		}
	}
}

// TestScanBackupKDC: a backup carrying private/kdc.conf was made by an MIT
// build (Fedora); one without it by a Heimdal build (Debian).
func TestScanBackupKDC(t *testing.T) {
	info, err := ScanBackupInfo(writeBackup(t, tarBytes(t, goodMembers(), true)))
	if err != nil || info.KDC != KDCHeimdal || string(info.Conf) != backupConf {
		t.Fatalf("heimdal: %+v %v", info, err)
	}
	ms := append(goodMembers(), member{name: "./private/kdc.conf", typ: tar.TypeReg, body: "[kdcdefaults]\n"})
	p := writeBackup(t, tarBytes(t, ms, true))
	if info, err = ScanBackupInfo(p); err != nil || info.KDC != KDCMIT {
		t.Fatalf("mit: %+v %v", info, err)
	}
	e, err := Prepare(p, filepath.Join(t.TempDir(), "c"), "drill", "lab.test", "/var/lib/x/restore", "")
	if err != nil || e.BackupKDC != KDCMIT {
		t.Fatalf("prepare: %+v %v", e, err)
	}
}

func TestScanBackupRefuses(t *testing.T) {
	cases := map[string]member{
		"symlink":          {name: "./private/tls", typ: tar.TypeSymlink, link: "/etc"},
		"relative symlink": {name: "./private/x", typ: tar.TypeSymlink, link: "../../../etc/cron.d"},
		"hard link":        {name: "./private/y", typ: tar.TypeLink, link: "etc/smb.conf"},
		"char device":      {name: "./dev-null", typ: tar.TypeChar},
		"block device":     {name: "./sda", typ: tar.TypeBlock},
		"fifo":             {name: "./fifo", typ: tar.TypeFifo},
		"absolute":         {name: "/etc/cron.d/x", typ: tar.TypeReg, body: "x"},
		"dot dot":          {name: "./private/../../x", typ: tar.TypeReg, body: "x"},
		"setuid":           {name: "./suid", typ: tar.TypeReg, body: "x", mode: 0o4755},
		"duplicate":        {name: "etc/smb.conf", typ: tar.TypeReg, body: "[global]\ninclude = /x\n"},
		"nested symlink":   {name: "./sysvol2", typ: tar.TypeReg}, // replaced below
	}
	for name, m := range cases {
		ms := goodMembers()
		if name == "nested symlink" {
			ms[5].children = append(ms[5].children, member{name: "lab.test/scripts", typ: tar.TypeSymlink, link: "/root"})
		} else {
			ms = append(ms, m)
		}
		if _, err := ScanBackup(writeBackup(t, tarBytes(t, ms, false))); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// No smb.conf.
	ms := goodMembers()
	ms = append(ms[:2], ms[3:]...)
	if _, err := ScanBackup(writeBackup(t, tarBytes(t, ms, false))); !errors.Is(err, ErrNoConf) {
		t.Errorf("missing smb.conf: %v", err)
	}
	// Not a tar at all.
	if _, err := ScanBackup(writeBackup(t, []byte("BZh9"))); err == nil {
		t.Error("garbage accepted")
	}
}

func TestPrepareAndFinalize(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "restore")
	backup := writeBackup(t, tarBytes(t, goodMembers(), true))
	cfg := filepath.Join(dir, "restore-smb.conf")
	e, err := Prepare(backup, cfg, "drill", "lab.test", target, "")
	if err != nil {
		t.Fatal(err)
	}
	if e.Workgroup != "LAB" || e.NetbiosName != "DRILL" || e.Realm != "LAB.TEST" {
		t.Fatalf("expect %+v", e)
	}
	gen, _ := os.ReadFile(cfg)
	if !strings.Contains(string(gen), "private dir = "+target+"/private") || strings.Contains(string(gen), "DC1") ||
		strings.Contains(string(gen), "functional level") {
		t.Fatalf("generated:\n%s", gen)
	}
	// A backup of a 2016 domain: the generated configuration carries the
	// level, so samba-tool's restored smb.conf keeps it.
	fl := goodMembers()
	fl[2].body = backupConf + "\tad dc functional level = 2016\n"
	e16, err := Prepare(writeBackup(t, tarBytes(t, fl, true)), filepath.Join(dir, "c16"), "drill", "lab.test", target, "")
	if err != nil || e16.FunctionalLevel != "2016" {
		t.Fatalf("2016 backup: %+v %v", e16, err)
	}
	if g16, _ := os.ReadFile(filepath.Join(dir, "c16")); !strings.Contains(string(g16), "\tad dc functional level = 2016\n") {
		t.Fatalf("generated for 2016:\n%s", g16)
	}
	// A container DC's backup names user.NTACL in its own smb.conf: that is
	// never taken from it. Only the restoring host's choice counts.
	ux := goodMembers()
	ux[2].body = backupConf + "\tacl_xattr:security_acl_name = user.NTACL\n"
	uxBackup := writeBackup(t, tarBytes(t, ux, true))
	eux, err := Prepare(uxBackup, filepath.Join(dir, "cux"), "drill", "lab.test", target, "")
	if gux, _ := os.ReadFile(filepath.Join(dir, "cux")); err != nil || eux.NTACLXattr != "" || strings.Contains(string(gux), "acl_xattr") {
		t.Fatalf("from the backup: %+v %v\n%s", eux, err, gux)
	}
	eu, err := Prepare(uxBackup, filepath.Join(dir, "cu"), "drill", "lab.test", target, NTACLXattrUser)
	if gu, _ := os.ReadFile(filepath.Join(dir, "cu")); err != nil || eu.NTACLXattr != NTACLXattrUser ||
		!strings.Contains(string(gu), "\tacl_xattr:security_acl_name = user.NTACL\n") {
		t.Fatalf("asked for: %+v %v\n%s", eu, err, gu)
	}
	if _, err := Prepare(uxBackup, filepath.Join(dir, "cbad"), "drill", "lab.test", target, "user.NTACL\ninclude = /etc/x"); err == nil {
		t.Fatal("invalid NT ACL attribute accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "cbad")); !os.IsNotExist(err) {
		t.Fatal("configuration written for an invalid NT ACL attribute")
	}
	// A second Prepare does not overwrite (O_EXCL).
	if _, err := Prepare(backup, cfg, "drill", "lab.test", target, ""); err == nil {
		t.Fatal("configuration overwritten")
	}
	// Finalize: samba-tool's output becomes the canonical file.
	if err := os.MkdirAll(filepath.Join(target, "etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(target, "etc", "smb.conf")
	_ = os.WriteFile(conf, []byte(strings.ReplaceAll(restored, lab.TargetDir, target)+"[evil]\n\tpath = /\n"), 0o644)
	rep, err := Finalize(e)
	if err != nil || len(rep.Dropped) != 1 {
		t.Fatalf("finalize %v %v", rep, err)
	}
	if b, _ := os.ReadFile(conf); !bytes.Equal(b, gen) {
		t.Fatalf("finalized:\n%s", b)
	}
	// A symbolic link in place of smb.conf is refused, not followed.
	_ = os.Remove(conf)
	_ = os.Symlink(cfg, conf)
	if _, err := Finalize(e); err == nil {
		t.Fatal("symlinked smb.conf accepted")
	}
	// A hostile backup is refused before anything is written.
	bad := goodMembers()
	bad[2].body = backupConf + "\tinclude = /etc/shadow\n"
	if _, err := Prepare(writeBackup(t, tarBytes(t, bad, false)), filepath.Join(dir, "c2"), "DRILL", "LAB.TEST", target, ""); err == nil {
		t.Fatal("include accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "c2")); !os.IsNotExist(err) {
		t.Fatal("configuration written for a refused backup")
	}
}
