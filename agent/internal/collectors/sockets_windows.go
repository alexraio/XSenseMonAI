//go:build windows

package collectors

import (
	"context"
	"os/exec"
	"time"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
)

// CollectSockets executes `netstat -ano` and enriches PIDs via Win32_Process (with tasklist fallback).
func CollectSockets(ctx context.Context, _ discovery.DiscoveryReport) []SocketSample {
	runCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "netstat", "-ano")
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return nil
	}
	samples := ParseWindowsNetstatOutput(string(out))
	if len(samples) == 0 {
		return nil
	}

	procs := queryWindowsProcesses(runCtx)
	EnrichWindowsSocketSamples(samples, procs)
	return samples
}

func queryWindowsProcesses(ctx context.Context) map[int]WindowsProcessInfo {
	psCmd := exec.CommandContext(
		ctx,
		"powershell",
		"-NoProfile",
		"-NonInteractive",
		"-Command",
		"Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress",
	)
	if out, err := psCmd.Output(); err == nil {
		if parsed := ParseWindowsProcessJSON(string(out)); len(parsed) > 0 {
			return parsed
		}
	}

	tlCmd := exec.CommandContext(ctx, "tasklist", "/FO", "CSV", "/NH")
	if out, err := tlCmd.Output(); err == nil {
		return ParseWindowsTasklistCSV(string(out))
	}
	return nil
}
