package collectors

import (
	"testing"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
)

func TestParseAuthLogLineAcrossPlatforms(t *testing.T) {
	linReport := discovery.DiscoveryReport{Host: "srv-linux", Platform: "linux", HostIPs: []string{"192.168.1.20"}}
	qnapReport := discovery.DiscoveryReport{Host: "qnap-nas", Platform: "qnap", HostIPs: []string{"192.168.1.30"}}

	ev, ok := ParseAuthLogLine("Dec 04 10:12:01 srv sshd[1234]: Failed password for invalid user admin from 198.51.100.42 port 55221 ssh2", linReport, "balanced")
	if !ok || ev.SubType != "ssh_failed" || ev.User != "admin" || ev.SrcIP != "198.51.100.42" {
		t.Fatalf("unexpected ssh_failed parse: ok=%v ev=%+v", ok, ev)
	}

	ev2, ok := ParseAuthLogLine("Dec 04 10:13:00 srv sudo: alice : 3 incorrect password attempts ; TTY=pts/0", linReport, "balanced")
	if !ok || ev2.SubType != "sudo_failed" || ev2.SeverityHint != "high" {
		t.Fatalf("unexpected sudo_failed parse: ok=%v ev=%+v", ok, ev2)
	}

	ev3, ok := ParseAuthLogLine("2026-12-04 10:15:00 qlogd: Login Fail user=admin from 203.0.113.88", qnapReport, "balanced")
	if !ok || ev3.SubType != "qnap_auth_failed" || ev3.SrcIP != "203.0.113.88" {
		t.Fatalf("unexpected qnap auth parse: ok=%v ev=%+v", ok, ev3)
	}
}
