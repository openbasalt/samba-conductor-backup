package drill

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/openbasalt/samba-conductor-ad/helper"
	"github.com/openbasalt/samba-conductor-ad/sambatool"
	"github.com/openbasalt/samba-conductor-backup/internal/config"
	"github.com/openbasalt/samba-conductor-backup/internal/dest"
	"github.com/openbasalt/samba-conductor-backup/internal/manifest"
	"github.com/openbasalt/samba-conductor-backup/internal/sambaconf"
	"github.com/openbasalt/samba-conductor-backup/internal/sign"
)

type fixture struct {
	d       *Drill
	store   dest.Store
	dcKey   sign.PrivateKey
	drillID *age.X25519Identity
	now     time.Time
	spec    SandboxSpec
	// samba replaces the Samba backup file of the next putBackup.
	samba []byte
	// hostKDC is the KDC flavour the drill host reports.
	hostKDC string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	cfg := &config.Config{Realm: "LAB.TEST", Destinations: []config.Destination{{Name: "local", Type: "local", Path: filepath.Join(root, "bucket")}},
		Drill: config.Drill{WorkDir: filepath.Join(root, "work"), ServerName: "DRILL", ProbeUser: "svc-drill-probe", TimeoutMinutes: 5,
			SambaBinary: "/usr/sbin/samba", SambaTool: "/usr/bin/samba-tool", UserNSBase: config.DefaultUserNSBase}}
	store, _ := dest.Open(cfg, cfg.Destinations[0])
	dcKey, _ := sign.Generate()
	drillKey, _ := sign.Generate()
	//lint:ignore SA1019 X25519 recipients are the current backup format; the post-quantum move is an open decision
	id, _ := age.GenerateX25519Identity()
	f := &fixture{store: store, dcKey: dcKey, drillID: id, now: time.Date(2026, 10, 3, 4, 0, 0, 0, time.UTC)}
	f.d = &Drill{Cfg: cfg, Store: store, Trusted: []sign.PublicKey{dcKey.Public()}, Key: drillKey, Identities: []age.Identity{id},
		ProbePassword: "pw", Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return f.now }, Version: "test"}
	f.d.sandbox = func(_ context.Context, _, specPath, pw string, _ io.Writer) (SandboxResult, error) {
		b, _ := os.ReadFile(specPath)
		_ = json.Unmarshal(b, &f.spec)
		if pw != "pw" {
			return SandboxResult{}, errors.New("password not passed")
		}
		if _, err := os.Stat(f.spec.BackupFile); err != nil {
			return SandboxResult{}, err
		}
		return SandboxResult{Checks: []helper.DrillCheck{{Name: "ldap", OK: true}, {Name: "users", OK: true, Detail: "3 users"}},
			RestoreMS: 1000, StartMS: 500, ChecksMS: 700, ReadyMS: 2300, Isolation: isolationUserNS}, nil
	}
	f.d.hostKDC = func(context.Context, string) (string, error) { return f.hostKDC, nil }
	f.hostKDC = sambaconf.KDCHeimdal
	return f
}

// putBackup stores an encrypted archive and its signed manifest.
func (f *fixture) putBackup(t *testing.T, id string, to age.Recipient) {
	t.Helper()
	var buf bytes.Buffer
	w, _ := age.Encrypt(&buf, to)
	tw := tar.NewWriter(w)
	meta, _ := json.Marshal(helper.ArchiveMeta{Format: helper.ArchiveFormat, ID: id, Realm: "LAB.TEST", DC: "dc1",
		SambaFile: "samba/samba-backup.tar.bz2", Users: helper.CountRange{Min: 3, Max: 3},
		Samples: []helper.ArchiveSample{{Kind: "user", Name: "Administrator", SID: "S-1-5-21-1-2-3-500"}}})
	for _, m := range []struct {
		n string
		b []byte
	}{{helper.ArchiveMetaName, meta}, {"samba/samba-backup.tar.bz2", f.sambaFile()}} {
		_ = tw.WriteHeader(&tar.Header{Name: m.n, Mode: 0o600, Size: int64(len(m.b)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(m.b)
	}
	_ = tw.Close()
	_ = w.Close()
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "a")
	_ = os.WriteFile(p, buf.Bytes(), 0o600)
	size, sum, md, _ := dest.FileDigests(p)
	if err := f.store.PutFile(ctx, dest.ArchiveKey("LAB.TEST", id), p, size, sum, md); err != nil {
		t.Fatal(err)
	}
	created, _ := time.Parse("20060102T150405Z", strings.SplitN(id, "-", 2)[0])
	env, _ := sign.Seal(f.dcKey, manifest.Manifest{Format: manifest.ManifestFormat, ID: id, Realm: "LAB.TEST", DC: "dc1", Size: size, SHA256: sum,
		Object: dest.ArchiveKey("LAB.TEST", id), CreatedAt: created})
	_ = f.store.PutBytes(ctx, dest.ManifestKey("LAB.TEST", id), env)
}

func (f *fixture) sambaFile() []byte {
	if f.samba != nil {
		return f.samba
	}
	// A 2016 domain, as the lab's: the level must reach the sandbox.
	return sambaBackup("\tad dc functional level = 2016\n")
}

// sambaBackup is a minimal Samba backup file (tar; samba-tool and the
// scan detect the compression), as a Heimdal build (Debian) makes it.
func sambaBackup(extra string) []byte {
	return sambaBackupKDC(extra, false)
}

// sambaBackupKDC is sambaBackup, as an MIT build (Fedora) makes it when
// mit is set (with private/kdc.conf).
func sambaBackupKDC(extra string, mit bool) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	conf := []byte("[global]\n\tnetbios name = DC1\n\trealm = LAB.TEST\n\tworkgroup = LAB\n" + extra)
	_ = tw.WriteHeader(&tar.Header{Name: "./etc", Mode: 0o755, Typeflag: tar.TypeDir})
	_ = tw.WriteHeader(&tar.Header{Name: "./etc/smb.conf", Mode: 0o644, Size: int64(len(conf)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(conf)
	if mit {
		kdc := []byte("[kdcdefaults]\n")
		_ = tw.WriteHeader(&tar.Header{Name: "./private", Mode: 0o700, Typeflag: tar.TypeDir})
		_ = tw.WriteHeader(&tar.Header{Name: "./private/kdc.conf", Mode: 0o644, Size: int64(len(kdc)), Typeflag: tar.TypeReg})
		_, _ = tw.Write(kdc)
	}
	_ = tw.Close()
	return buf.Bytes()
}

func (f *fixture) request(t *testing.T, id string, key sign.PrivateKey) {
	env, _ := sign.Seal(key, manifest.DrillRequest{Format: manifest.RequestFormat, ID: id, Realm: "LAB.TEST", RequestedBy: "lab.admin", At: f.now})
	k, _ := dest.DocKey(dest.RequestPrefix("LAB.TEST"), id)
	if err := f.store.PutBytes(context.Background(), k, env); err != nil {
		t.Fatal(err)
	}
}

func TestDrillOnRequest(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.putBackup(t, "20261002T023000Z-dc1", f.drillID.Recipient())
	f.putBackup(t, "20261003T023000Z-dc1", f.drillID.Recipient())
	if _, err := f.d.Run(ctx, Options{}); !errors.Is(err, ErrNothingToDo) {
		t.Fatalf("no request: %v", err)
	}
	// A request signed by an unknown key is ignored.
	forger, _ := sign.Generate()
	f.request(t, "forged-1", forger)
	if _, err := f.d.Run(ctx, Options{}); !errors.Is(err, ErrNothingToDo) {
		t.Fatalf("forged request honoured: %v", err)
	}
	f.request(t, "req-1", f.dcKey)
	rep, err := f.d.Run(ctx, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Drill.BackupID != "20261003T023000Z-dc1" || !rep.Drill.Passed || rep.Drill.RequestID != "req-1" || rep.Drill.RTOMS < 2300 {
		t.Fatalf("report %+v", rep.Drill)
	}
	if f.spec.ProbeUser != "svc-drill-probe" || f.spec.Users.Max != 3 || len(f.spec.Samples) != 1 || f.spec.ServerName != "DRILL" ||
		f.spec.Workgroup != "LAB" || f.spec.FunctionalLevel != "2016" || filepath.Base(f.spec.ConfigFile) != "restore-smb.conf" {
		t.Fatalf("spec %+v", f.spec)
	}
	if c := rep.Drill.Checks[1]; c.Name != "config" || !strings.Contains(c.Detail, "functional level 2016") {
		t.Fatalf("config check %+v", c)
	}
	// The sandbox runs in a user namespace on the configured range.
	if c := rep.Drill.Checks[2]; c.Name != "sandbox" || !c.OK || c.Detail != isolationUserNS {
		t.Fatalf("sandbox check %+v", c)
	}
	if f.spec.UserNSBase != config.DefaultUserNSBase || f.spec.AcceptNoUserNS {
		t.Fatalf("spec user namespace %+v", f.spec)
	}
	// Plaintext removed.
	if entries, _ := os.ReadDir(f.d.Cfg.Drill.WorkDir); len(entries) > 3 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("work dir left: %v", names)
	}
	if _, err := os.Stat(filepath.Join(f.d.Cfg.Drill.WorkDir, rep.Drill.ID)); !os.IsNotExist(err) {
		t.Fatal("drill directory not removed")
	}
	// The signed report is in the bucket.
	objs, _ := f.store.List(ctx, dest.ReportPrefix("LAB.TEST"))
	if len(objs) != 1 {
		t.Fatalf("reports %v", objs)
	}
	b, _ := dest.ReadAll(ctx, f.store, objs[0].Key, 1<<20)
	var got manifest.DrillReport
	if _, err := sign.Open(b, []sign.PublicKey{f.d.Key.Public()}, &got); err != nil || !got.Drill.Passed {
		t.Fatalf("report %v", err)
	}
	// The same request is not handled twice.
	if _, err := f.d.Run(ctx, Options{}); !errors.Is(err, ErrNothingToDo) {
		t.Fatalf("request repeated: %v", err)
	}
}

func TestDrillFailures(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	//lint:ignore SA1019 X25519 recipients are the current backup format; the post-quantum move is an open decision
	other, _ := age.GenerateX25519Identity()
	// Encrypted to someone else: the drill identity cannot decrypt it.
	f.putBackup(t, "20261003T023000Z-dc1", other.Recipient())
	rep, err := f.d.Run(ctx, Options{Force: true})
	if err == nil || rep.Drill.Passed || !strings.Contains(rep.Drill.Error, "identity does not match") {
		t.Fatalf("wrong key: %v %+v", err, rep.Drill)
	}
	// A tampered archive (same size) fails the integrity check.
	f.putBackup(t, "20261003T033000Z-dc1", f.drillID.Recipient())
	p := filepath.Join(f.d.Cfg.Destinations[0].Path, "domain", "lab.test", "20261003T033000Z-dc1.tar.age")
	raw, _ := os.ReadFile(p)
	raw[len(raw)-5] ^= 0xff
	_ = os.WriteFile(p, raw, 0o600)
	rep, err = f.d.Run(ctx, Options{Force: true, BackupID: "20261003T033000Z-dc1"})
	if err == nil || !strings.Contains(rep.Drill.Error, "SHA-256") {
		t.Fatalf("tampered: %v %+v", err, rep.Drill)
	}
	// A failing check fails the drill.
	f.putBackup(t, "20261003T043000Z-dc1", f.drillID.Recipient())
	f.d.sandbox = func(context.Context, string, string, string, io.Writer) (SandboxResult, error) {
		return SandboxResult{Checks: []helper.DrillCheck{{Name: "kerberos", OK: false, Detail: "refused"}}}, nil
	}
	rep, err = f.d.Run(ctx, Options{Force: true})
	if err == nil || rep.Drill.Passed || rep.Drill.RTOMS != 0 {
		t.Fatalf("failed check: %v %+v", err, rep.Drill)
	}
}

// TestDrillRefusesHostileConfig: a backup whose smb.conf pulls in other
// configuration fails the drill before the sandbox starts, with the reason
// in the report.
func TestDrillRefusesHostileConfig(t *testing.T) {
	f := newFixture(t)
	called := false
	f.d.sandbox = func(context.Context, string, string, string, io.Writer) (SandboxResult, error) {
		called = true
		return SandboxResult{}, nil
	}
	f.samba = sambaBackup("\tconfig backend = registry\n")
	f.putBackup(t, "20261003T023000Z-dc1", f.drillID.Recipient())
	rep, err := f.d.Run(context.Background(), Options{Force: true})
	if err == nil || rep.Drill.Passed || called || !strings.Contains(rep.Drill.Error, "config backend") {
		t.Fatalf("hostile smb.conf: %v %+v (sandbox called: %v)", err, rep.Drill, called)
	}
}

// TestDrillRollback: when newer backups disappear from the bucket, drills
// of "the newest backup" are refused until the operator accepts it.
func TestDrillRollback(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.putBackup(t, "20261002T023000Z-dc1", f.drillID.Recipient())
	f.putBackup(t, "20261003T023000Z-dc1", f.drillID.Recipient())
	if rep, err := f.d.Run(ctx, Options{Force: true}); err != nil || rep.Drill.BackupID != "20261003T023000Z-dc1" {
		t.Fatalf("first drill: %v", err)
	}
	// A bucket writer deletes the newest backup's manifest.
	if err := f.store.Delete(ctx, dest.ManifestKey("LAB.TEST", "20261003T023000Z-dc1")); err != nil {
		t.Fatal(err)
	}
	rep, err := f.d.Run(ctx, Options{Force: true})
	if err == nil || rep.Drill.Passed || !strings.Contains(rep.Drill.Error, "possible rollback") {
		t.Fatalf("rollback drilled: %v %+v", err, rep.Drill)
	}
	// A scheduled run without a request reports it too.
	if _, err := f.d.Run(ctx, Options{}); err == nil || !strings.Contains(err.Error(), "possible rollback") {
		t.Fatalf("scheduled run: %v", err)
	}
	// An explicit backup is still drilled.
	if rep, err := f.d.Run(ctx, Options{Force: true, BackupID: "20261002T023000Z-dc1"}); err != nil || !rep.Drill.Passed {
		t.Fatalf("explicit backup: %v", err)
	}
	// The operator accepts the older backup: the mark is reset.
	if rep, err := f.d.Run(ctx, Options{Force: true, AcceptOlder: true}); err != nil || rep.Drill.BackupID != "20261002T023000Z-dc1" {
		t.Fatalf("accepted: %v", err)
	}
	if rep, err := f.d.Run(ctx, Options{Force: true}); err != nil || !rep.Drill.Passed {
		t.Fatalf("after accepting: %v", err)
	}
	if m, err := ReadMark(f.d.Cfg.Drill.WorkDir); err != nil || m == nil || m.ID != "20261002T023000Z-dc1" {
		t.Fatalf("mark %v %v", m, err)
	}
}

// TestDrillRefusesKDCMismatch: a backup of a Heimdal build drilled on an
// MIT build (and the reverse) is refused before the sandbox starts, with
// the reason in the report. Matching flavours pass.
func TestDrillRefusesKDCMismatch(t *testing.T) {
	for _, c := range []struct {
		name       string
		backupMIT  bool
		host       string
		wantRefuse bool
	}{
		{"debian backup on fedora", false, sambaconf.KDCMIT, true},
		{"fedora backup on debian", true, sambaconf.KDCHeimdal, true},
		{"fedora backup on fedora", true, sambaconf.KDCMIT, false},
		{"debian backup on debian", false, sambaconf.KDCHeimdal, false},
	} {
		f := newFixture(t)
		called := false
		inner := f.d.sandbox
		f.d.sandbox = func(ctx context.Context, exe, spec, pw string, w io.Writer) (SandboxResult, error) {
			called = true
			return inner(ctx, exe, spec, pw, w)
		}
		f.hostKDC = c.host
		f.samba = sambaBackupKDC("", c.backupMIT)
		f.putBackup(t, "20261003T023000Z-dc1", f.drillID.Recipient())
		rep, err := f.d.Run(context.Background(), Options{Force: true})
		if c.wantRefuse {
			// The whole message, remedy included, reaches the report.
			if err == nil || rep.Drill.Passed || called || !strings.Contains(rep.Drill.Error, "unsupported drill") ||
				!strings.HasSuffix(rep.Drill.Error, "drill on a host whose Samba build matches the DC's") {
				t.Errorf("%s: %v %+v (sandbox called: %v)", c.name, err, rep.Drill, called)
			}
			continue
		}
		if err != nil || !rep.Drill.Passed || !called {
			t.Errorf("%s: %v %+v", c.name, err, rep.Drill)
		}
	}
}

// TestDrillKDCUnknown: a host whose KDC flavour cannot be told fails the
// drill (closed) before the sandbox starts.
func TestDrillKDCUnknown(t *testing.T) {
	f := newFixture(t)
	called := false
	f.d.sandbox = func(context.Context, string, string, string, io.Writer) (SandboxResult, error) {
		called = true
		return SandboxResult{}, nil
	}
	f.d.hostKDC = func(context.Context, string) (string, error) { return "", errors.New("no samba module") }
	f.putBackup(t, "20261003T023000Z-dc1", f.drillID.Recipient())
	rep, err := f.d.Run(context.Background(), Options{Force: true})
	if err == nil || rep.Drill.Passed || called || !strings.Contains(rep.Drill.Error, "which KDC") {
		t.Fatalf("%v %+v (sandbox called: %v)", err, rep.Drill, called)
	}
}

// TestDrillAcceptNoUserNS: the opt-out reaches the sandbox from the flag
// or the configuration, and a drill that ran without a user namespace says
// so in its checks.
func TestDrillAcceptNoUserNS(t *testing.T) {
	f := newFixture(t)
	f.putBackup(t, "20261003T023000Z-dc1", f.drillID.Recipient())
	inner := f.d.sandbox
	f.d.sandbox = func(ctx context.Context, exe, spec, pw string, w io.Writer) (SandboxResult, error) {
		res, err := inner(ctx, exe, spec, pw, w)
		res.Isolation = isolationHostRoot
		return res, err
	}
	rep, err := f.d.Run(context.Background(), Options{Force: true, AcceptNoUserNS: true})
	if err != nil || !f.spec.AcceptNoUserNS {
		t.Fatalf("flag: %v %+v", err, f.spec)
	}
	found := false
	for _, c := range rep.Drill.Checks {
		found = found || (c.Name == "sandbox" && c.Detail == isolationHostRoot)
	}
	if !found {
		t.Fatalf("checks %+v", rep.Drill.Checks)
	}
	f.d.Cfg.Drill.AcceptNoUserNS = true
	if _, err := f.d.Run(context.Background(), Options{Force: true, BackupID: "20261003T023000Z-dc1"}); err != nil || !f.spec.AcceptNoUserNS {
		t.Fatalf("config: %v %+v", err, f.spec)
	}
}

// TestTruncateError: the refusals that name a remedy fit in a report; longer
// messages are cut on a rune boundary.
func TestTruncateError(t *testing.T) {
	for _, msg := range []string{
		checkKDC(sambaconf.KDCHeimdal, sambaconf.KDCMIT).Error(),
		checkKDC(sambaconf.KDCMIT, sambaconf.KDCHeimdal).Error(),
		noUserNSError(&os.SyscallError{Syscall: "fork/exec /proc/self/exe", Err: syscall.EPERM}).Error(),
	} {
		if got := truncateError(msg); got != msg {
			t.Errorf("cut: %q", got)
		}
	}
	long := strings.Repeat("é", maxReportError)
	got := truncateError(long)
	if len(got) > maxReportError || !strings.HasSuffix(got, "...") || !utf8.ValidString(got) {
		t.Fatalf("%d bytes, valid %v", len(got), utf8.ValidString(got))
	}
}

// TestDrillSysvolNTACLs: a backup without sysvol NT ACLs (as the
// least-privilege backup account takes them) says so in the config check
// and asks the sandbox to rebuild them.
func TestDrillSysvolNTACLs(t *testing.T) {
	f := newFixture(t)
	f.putBackup(t, "20261003T023000Z-dc1", f.drillID.Recipient())
	rep, err := f.d.Run(context.Background(), Options{Force: true})
	if err != nil || f.spec.SysvolNTACLs {
		t.Fatalf("%v %+v", err, f.spec)
	}
	if c := rep.Drill.Checks[1]; c.Name != "config" || !strings.Contains(c.Detail, "no sysvol NT ACLs in the backup (rebuilt at restore)") {
		t.Fatalf("config check %+v", c)
	}
}

// TestSysvolACLCheck: the sandbox's sysvol_acl check, from samba-tool's
// result (a stand-in here).
func TestSysvolACLCheck(t *testing.T) {
	for _, c := range []struct {
		exit   int
		ok     bool
		detail string
	}{{0, true, "rebuilt from the directory (the backup carries no NT ACLs); sysvolcheck passed"}, {255, false, "sysvolreset failed"}} {
		bin := filepath.Join(t.TempDir(), "samba-tool")
		script := "#!/bin/sh\necho 'ERROR: lab' >&2\nexit " + strconv.Itoa(c.exit) + "\n"
		if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		r := &sambatool.Runner{Binary: bin, Credentials: sambatool.LocalSystem{}}
		got := sysvolACLCheck(context.Background(), r, SandboxSpec{TargetDir: "/var/lib/x/restore"})
		if got.Name != "sysvol_acl" || got.OK != c.ok || !strings.Contains(got.Detail, c.detail) {
			t.Errorf("exit %d: %+v", c.exit, got)
		}
	}
}
