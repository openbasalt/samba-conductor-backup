package drill

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/openbasalt/samba-conductor-backup/internal/sambaconf"
)

// Samba builds with one of two KDCs: Heimdal (embedded; Debian, Ubuntu)
// or MIT Kerberos (krb5kdc with Samba's KDB plugin; Fedora, RHEL). A
// restored domain keeps the KDC files of the build that made the backup
// (an MIT build reads private/kdc.conf, which a Heimdal DC never wrote), so
// drilling a backup on a drill host of the other flavour is not supported:
// the drill refuses it before the sandbox starts.

// kdcProbe asks Samba's Python bindings which KDC the build uses.
const kdcProbe = "import samba; print('heimdal' if samba.is_heimdal_built() else 'mit')"

// hostKDC reports the KDC flavour of the drill host's Samba: it runs the
// probe with the interpreter samba-tool runs under (its #! line).
func hostKDC(ctx context.Context, sambaTool string) (string, error) {
	py, err := scriptInterpreter(sambaTool)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// -I: no environment variables, user site or current directory on the
	// module path; only the system's.
	cmd := exec.CommandContext(ctx, py, "-I", "-c", kdcProbe)
	cmd.Env = sandboxEnv
	cmd.Dir = "/"
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %w", py, err)
	}
	switch v := strings.TrimSpace(string(out)); v {
	case sambaconf.KDCHeimdal, sambaconf.KDCMIT:
		return v, nil
	default:
		return "", fmt.Errorf("%s: unexpected answer %q", py, v)
	}
}

// scriptInterpreter reads a script's #! line (sambaconf.ScriptInterpreter).
var scriptInterpreter = sambaconf.ScriptInterpreter

// errKDCMismatch: the backup and the drill host use different KDCs.
var errKDCMismatch = errors.New("unsupported drill: KDC flavours differ")

// checkKDC refuses a backup made by a build with another KDC than the
// drill host's.
func checkKDC(backup, host string) error {
	if backup == host {
		return nil
	}
	return fmt.Errorf("%w: the backup was made by a Samba build with the %s KDC and this drill host's Samba uses the %s KDC "+
		"(for example a backup of a Debian DC on a Fedora drill host). Drilling across KDC flavours is not supported: "+
		"drill on a host whose Samba build matches the DC's", errKDCMismatch, kdcName(backup), kdcName(host))
}

func kdcName(f string) string {
	if f == sambaconf.KDCMIT {
		return "MIT Kerberos"
	}
	return "Heimdal"
}
