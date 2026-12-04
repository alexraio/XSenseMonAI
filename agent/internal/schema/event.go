// Package schema defines the canonical JSON contract between pfsensemon-agent and Vector/Loki.
package schema

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

const SchemaVersion = "1.0"

// EndpointEvent represents a single normalized endpoint audit record.
type EndpointEvent struct {
	SchemaVersion     string   `json:"schema_version"`
	EventID           string   `json:"event_id"`
	Timestamp         string   `json:"timestamp"`
	Host              string   `json:"host"`
	HostOS            string   `json:"host_os"`
	HostIPs           []string `json:"host_ips"`
	HostMACs          []string `json:"host_macs"`
	Category          string   `json:"category"`
	SubType           string   `json:"sub_type"`
	SeverityHint      string   `json:"severity_hint"`
	Action            string   `json:"action"`
	User              string   `json:"user,omitempty"`
	ProcessName       string   `json:"process_name,omitempty"`
	BinaryPath        string   `json:"binary_path,omitempty"`
	PID               int      `json:"pid,omitempty"`
	PPID              int      `json:"ppid,omitempty"`
	Cmdline           string   `json:"cmdline,omitempty"`
	SrcIP             string   `json:"src_ip,omitempty"`
	SrcPort           string   `json:"src_port,omitempty"`
	DstIP             string   `json:"dst_ip,omitempty"`
	DstPort           string   `json:"dst_port,omitempty"`
	Proto             string   `json:"proto,omitempty"`
	PersistenceKind   string   `json:"persistence_kind,omitempty"`
	PersistencePath   string   `json:"persistence_path,omitempty"`
	PersistenceChange string   `json:"persistence_change,omitempty"`
	PrivacyProfile    string   `json:"privacy_profile"`
	RawLog            string   `json:"raw_log,omitempty"`
	HitCount          int      `json:"hit_count"`
}

// NewEventID generates a compact random 16-hex-char event identifier.
func NewEventID() string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return hex.EncodeToString([]byte(time.Now().UTC().Format("150405.000")))
	}
	return hex.EncodeToString(buf[:])
}

// NewBaseEvent initializes common envelope fields on an EndpointEvent.
func NewBaseEvent(host, hostOS string, ips, macs []string, profile, category, subType, severity, action string) EndpointEvent {
	if ips == nil {
		ips = []string{}
	}
	if macs == nil {
		macs = []string{}
	}
	if severity == "" {
		severity = "info"
	}
	return EndpointEvent{
		SchemaVersion:  SchemaVersion,
		EventID:        NewEventID(),
		Timestamp:      time.Now().UTC().Format(time.RFC3339Nano),
		Host:           host,
		HostOS:         hostOS,
		HostIPs:        ips,
		HostMACs:       macs,
		Category:       category,
		SubType:        subType,
		SeverityHint:   severity,
		Action:         action,
		PrivacyProfile: profile,
		HitCount:       1,
	}
}
