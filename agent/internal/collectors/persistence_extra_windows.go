//go:build windows

package collectors

import (
	"context"
	"os/exec"
	"time"
)

var windowsRunKeys = []string{
	`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`,
	`HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`,
	`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
	`HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`,
}

func collectPlatformPersistenceEntries() map[string]baselineEntry {
	out := make(map[string]baselineEntry)

	for _, regKey := range windowsRunKeys {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		cmd := exec.CommandContext(ctx, "reg", "query", regKey)
		raw, err := cmd.Output()
		cancel()
		if err != nil {
			continue
		}
		for k, h := range ParseWindowsRegQueryOutput(string(raw), regKey) {
			out[k] = baselineEntry{Kind: "windows_registry_run", Hash: h}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	cmd := exec.CommandContext(ctx, "schtasks", "/query", "/fo", "CSV", "/nh")
	raw, err := cmd.Output()
	cancel()
	if err == nil {
		for k, h := range ParseWindowsSchtasksCSV(string(raw)) {
			out[k] = baselineEntry{Kind: "windows_scheduled_tasks", Hash: h}
		}
	}
	return out
}
