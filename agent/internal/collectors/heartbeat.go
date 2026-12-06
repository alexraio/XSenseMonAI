// Package collectors implements OS-specific and shared telemetry collectors.
package collectors

import (
	"github.com/alexraio/pfsensemon/agent/internal/discovery"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

// BuildHeartbeat creates a host identity & liveness heartbeat event.
func BuildHeartbeat(report discovery.DiscoveryReport, profile string) schema.EndpointEvent {
	return schema.NewBaseEvent(
		report.Host,
		report.Platform,
		report.HostIPs,
		report.HostMACs,
		profile,
		"heartbeat",
		"agent_heartbeat",
		"info",
		"alive",
	)
}
