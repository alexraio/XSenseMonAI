//go:build windows

package discovery

import (
	"os"
	"os/exec"
)

func isCurrentUserPrivileged() bool {
	// Opening PhysicalDrive0 read-only succeeds only when running elevated (Admin / LocalSystem).
	if f, err := os.Open(`\\.\PHYSICALDRIVE0`); err == nil {
		_ = f.Close()
		return true
	}
	cmd := exec.Command("net", "session")
	return cmd.Run() == nil
}
