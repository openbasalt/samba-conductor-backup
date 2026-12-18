package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// TestRestoreNTACLXattrFlag: --ntacl-xattr takes Samba's default or
// user.NTACL and nothing else; a refused value stops the restore before
// the configuration is even read.
func TestRestoreNTACLXattrFlag(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.toml")
	base := []string{"latest", "--config", missing, "--identity", "/k", "--target", "/t", "--newservername", "DC3"}
	for _, v := range []string{"user.ntacl", "trusted.NTACL", "user.NTACL\ninclude = /etc/x", ""} {
		err := cmdRestore(context.Background(), append(append([]string{}, base...), "--ntacl-xattr", v))
		if v == "" {
			// Empty is Samba's default too: on to the configuration.
			if err == nil || strings.Contains(err.Error(), "--ntacl-xattr") {
				t.Errorf("%q: %v", v, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "--ntacl-xattr") {
			t.Errorf("%q: %v", v, err)
		}
	}
	for _, v := range []string{"security.NTACL", "user.NTACL"} {
		err := cmdRestore(context.Background(), append(append([]string{}, base...), "--ntacl-xattr", v))
		if err == nil || strings.Contains(err.Error(), "--ntacl-xattr") || !strings.Contains(err.Error(), "missing.toml") {
			t.Errorf("%q: %v", v, err)
		}
	}
}
