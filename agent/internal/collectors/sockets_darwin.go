//go:build darwin

package collectors

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
)

// CollectSockets executes `lsof -nP -i -F pcnTu` and enriches each PID via `ps`.
func CollectSockets(ctx context.Context, _ discovery.DiscoveryReport) []SocketSample {
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "lsof", "-nP", "-i", "-F", "pcnPTuL")
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return nil
	}

	samples := ParseLsofOutput(string(out))
	if len(samples) == 0 {
		return nil
	}

	cache := make(map[int]darwinPSInfo)

	for i := range samples {
		pid := samples[i].PID
		if pid <= 0 {
			continue
		}
		info, ok := cache[pid]
		if !ok {
			info = queryDarwinPS(runCtx, pid)
			cache[pid] = info
		}
		if info.binary != "" {
			samples[i].BinaryPath = info.binary
		}
		if info.cmdline != "" {
			samples[i].Cmdline = info.cmdline
		}
		if samples[i].User == "" && info.user != "" {
			samples[i].User = info.user
		}
	}
	return samples
}

type darwinPSInfo struct {
	binary  string
	cmdline string
	user    string
}

func queryDarwinPS(ctx context.Context, pid int) darwinPSInfo {
	var res darwinPSInfo
	// First get user & binary path (`comm`)
	c1 := exec.CommandContext(ctx, "ps", "-p", strconv.Itoa(pid), "-o", "user=,comm=")
	if out1, err := c1.Output(); err == nil {
		fields := strings.Fields(strings.TrimSpace(string(out1)))
		if len(fields) >= 2 {
			res.user = fields[0]
			res.binary = strings.Join(fields[1:], " ")
		}
	}
	// Then get full command line (`args`)
	c2 := exec.CommandContext(ctx, "ps", "-p", strconv.Itoa(pid), "-o", "args=")
	if out2, err := c2.Output(); err == nil {
		res.cmdline = strings.TrimSpace(string(out2))
	}
	return res
}
