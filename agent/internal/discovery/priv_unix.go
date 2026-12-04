//go:build !windows

package discovery

import "os"

func isCurrentUserPrivileged() bool {
	return os.Geteuid() == 0
}
