//go:build windows

package collectors

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

type winChannelSpec struct {
	name     string
	eventIDs string
}

var windowsChannelSpecs = map[string]winChannelSpec{
	"Security":                                 {name: "Security", eventIDs: "(EventID=4625 or EventID=4720 or EventID=4722 or EventID=4732 or EventID=4698)"},
	"System":                                   {name: "System", eventIDs: "(EventID=7045)"},
	"Microsoft-Windows-PowerShell/Operational": {name: "Microsoft-Windows-PowerShell/Operational", eventIDs: "(EventID=4104)"},
}

// StartAuthCollector polls discovered Windows Event Log channels using EventRecordID cursors.
func StartAuthCollector(ctx context.Context, report discovery.DiscoveryReport, profile string, out chan<- schema.EndpointEvent) {
	if !report.UseWindowsEventLog || len(report.WindowsEventChannels) == 0 {
		return
	}

	cursors := make(map[string]uint64)
	for _, ch := range report.WindowsEventChannels {
		cursors[ch] = latestWindowsRecordID(ctx, ch)
	}

	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, ch := range report.WindowsEventChannels {
					spec, ok := windowsChannelSpecs[ch]
					if !ok {
						continue
					}
					lastID := cursors[ch]
					xpath := fmt.Sprintf("*[System[%s and EventRecordID>%d]]", spec.eventIDs, lastID)
					runCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
					cmd := exec.CommandContext(runCtx, "wevtutil", "qe", spec.name, "/q:"+xpath, "/c:100", "/f:xml")
					raw, err := cmd.Output()
					cancel()
					if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
						continue
					}

					events, maxID := ParseWindowsEventsXML(string(raw), report, profile)
					if maxID > cursors[ch] {
						cursors[ch] = maxID
					}
					for _, ev := range events {
						select {
						case out <- ev:
						case <-ctx.Done():
							return
						}
					}
				}
			}
		}
	}()
}

func latestWindowsRecordID(ctx context.Context, channel string) uint64 {
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "wevtutil", "qe", channel, "/c:1", "/rd:true", "/f:xml")
	raw, err := cmd.Output()
	if err != nil {
		return 0
	}
	_, maxID := ParseWindowsEventsXML(string(raw), discovery.DiscoveryReport{}, "balanced")
	return maxID
}
