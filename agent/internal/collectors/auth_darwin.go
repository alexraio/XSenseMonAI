//go:build darwin

package collectors

import (
	"bufio"
	"context"
	"os/exec"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

// StartAuthCollector streams macOS Unified Log security events (sshd, sudo, authd, dscl).
func StartAuthCollector(ctx context.Context, report discovery.DiscoveryReport, profile string, out chan<- schema.EndpointEvent) {
	if !report.UseMacOSUnifiedLog {
		return
	}
	go func() {
		predicate := `process == "sshd" OR process == "sudo" OR process == "authd" OR process == "dscl" OR process == "su"`
		cmd := exec.CommandContext(ctx, "/usr/bin/log", "stream", "--style", "compact", "--predicate", predicate)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return
		}
		if err := cmd.Start(); err != nil {
			return
		}
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if ev, ok := ParseAuthLogLine(scanner.Text(), report, profile); ok {
				select {
				case out <- ev:
				case <-ctx.Done():
					_ = cmd.Wait()
					return
				}
			}
		}
		_ = cmd.Wait()
	}()
}
