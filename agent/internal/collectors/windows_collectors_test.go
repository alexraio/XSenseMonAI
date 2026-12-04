package collectors

import (
	"testing"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
)

func TestParseWindowsEventsXML(t *testing.T) {
	rawXML := `
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <EventRecordID>101</EventRecordID>
    <Channel>Security</Channel>
    <Computer>win-workstation</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">alice</Data>
    <Data Name="IpAddress">203.0.113.55</Data>
    <Data Name="Status">0xc000006d</Data>
    <Data Name="ProcessName">C:\Windows\System32\svchost.exe</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>7045</EventID>
    <EventRecordID>105</EventRecordID>
    <Channel>System</Channel>
  </System>
  <EventData>
    <Data Name="ServiceName">EvilSvc</Data>
    <Data Name="ImagePath">C:\ProgramData\evil\svc.exe</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4698</EventID>
    <EventRecordID>107</EventRecordID>
    <Channel>Security</Channel>
  </System>
  <EventData>
    <Data Name="SubjectUserName">SYSTEM</Data>
    <Data Name="TaskName">\UpdaterTask</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4720</EventID>
    <EventRecordID>109</EventRecordID>
    <Channel>Security</Channel>
  </System>
  <EventData>
    <Data Name="TargetUserName">backdoor</Data>
    <Data Name="SubjectUserName">Administrator</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4104</EventID>
    <EventRecordID>110</EventRecordID>
    <Channel>Microsoft-Windows-PowerShell/Operational</Channel>
  </System>
  <EventData>
    <Data Name="ScriptBlockText">Get-Date -Format o</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4104</EventID>
    <EventRecordID>112</EventRecordID>
    <Channel>Microsoft-Windows-PowerShell/Operational</Channel>
  </System>
  <EventData>
    <Data Name="ScriptBlockText">powershell -ExecutionPolicy Bypass -EncodedCommand SQBFAFgA</Data>
  </EventData>
</Event>
`
	report := discovery.DiscoveryReport{Host: "win-workstation", Platform: "windows", HostIPs: []string{"192.168.1.75"}}
	events, maxID := ParseWindowsEventsXML(rawXML, report, "balanced")
	if maxID != 112 {
		t.Fatalf("expected maxRecordID=112, got %d", maxID)
	}
	// Benign 4104 ("Get-Date") must be filtered at edge -> 5 events total
	if len(events) != 5 {
		t.Fatalf("expected 5 parsed events (benign 4104 dropped), got %d: %+v", len(events), events)
	}
	if events[0].SubType != "windows_logon_failed" || events[0].SrcIP != "203.0.113.55" || events[0].User != "alice" {
		t.Fatalf("unexpected 4625 parse: %+v", events[0])
	}
	if events[1].SubType != "windows_service_installed" || events[1].PersistenceKind != "windows_service" {
		t.Fatalf("unexpected 7045 parse: %+v", events[1])
	}
	if events[2].SubType != "windows_scheduled_task_change" || events[2].PersistencePath != `\UpdaterTask` {
		t.Fatalf("unexpected 4698 parse: %+v", events[2])
	}
	if events[3].SubType != "windows_user_mod" || events[3].User != "backdoor" {
		t.Fatalf("unexpected 4720 parse: %+v", events[3])
	}
	if events[4].SubType != "windows_powershell_suspicious" || events[4].SeverityHint != "high" {
		t.Fatalf("unexpected 4104 suspicious parse: %+v", events[4])
	}
}

func TestParseWindowsPersistenceParsers(t *testing.T) {
	regOut := `
HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run
    SecurityHealth    REG_EXPAND_SZ    %windir%\system32\SecurityHealthSystray.exe
    EvilAgent    REG_SZ    "C:\Users\alice\AppData\Local\Temp\beacon.exe"
`
	regMap := ParseWindowsRegQueryOutput(regOut, `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`)
	if len(regMap) != 2 {
		t.Fatalf("expected 2 registry entries, got %d: %+v", len(regMap), regMap)
	}
	if _, ok := regMap[`HKLM\Software\Microsoft\Windows\CurrentVersion\Run\EvilAgent`]; !ok {
		t.Fatalf("missing EvilAgent key in %+v", regMap)
	}

	schtasksCSV := `"\Microsoft\Windows\Defrag\ScheduledDefrag","N/A","Ready"
"\CustomUpdater","2026-12-04 14:00:00","Ready"
`
	taskMap := ParseWindowsSchtasksCSV(schtasksCSV)
	if len(taskMap) != 1 {
		t.Fatalf("expected Microsoft\\Windows tasks excluded and 1 custom task retained, got %+v", taskMap)
	}
	if _, ok := taskMap[`task:\CustomUpdater`]; !ok {
		t.Fatalf("expected task:\\CustomUpdater in %+v", taskMap)
	}
}

func TestParseWindowsNetstatAndProcessEnrichment(t *testing.T) {
	netstatOut := `
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       900
  TCP    192.168.1.75:51234     198.51.100.77:4444     ESTABLISHED     4512
  TCP    127.0.0.1:8080         127.0.0.1:50001        ESTABLISHED     4512
  TCP    [::]:445               [::]:0                 LISTENING       4
  UDP    192.168.1.75:55000     198.51.100.88:5353                     4512
`
	samples := ParseWindowsNetstatOutput(netstatOut)
	if len(samples) != 4 {
		t.Fatalf("expected 4 non-loopback socket samples, got %d: %+v", len(samples), samples)
	}

	cimJSON := `[{"ProcessId":4512,"Name":"beacon.exe","ExecutablePath":"C:\\Users\\alice\\AppData\\Local\\Temp\\beacon.exe","CommandLine":"beacon.exe --c2 198.51.100.77:4444"}]`
	procs := ParseWindowsProcessJSON(cimJSON)
	EnrichWindowsSocketSamples(samples, procs)

	var foundOutbound bool
	for _, s := range samples {
		if s.Action == "connect" && s.DstIP == "198.51.100.77" {
			foundOutbound = true
			if s.ProcessName != "beacon.exe" || s.BinaryPath != `C:\Users\alice\AppData\Local\Temp\beacon.exe` {
				t.Fatalf("unexpected enriched outbound sample: %+v", s)
			}
		}
	}
	if !foundOutbound {
		t.Fatal("expected enriched outbound sample for 198.51.100.77")
	}

	// Single-object CIM JSON + tasklist CSV fallback
	single := ParseWindowsProcessJSON(`{"ProcessId":900,"Name":"svchost.exe","ExecutablePath":"C:\\Windows\\System32\\svchost.exe","CommandLine":"svchost.exe -k netsvcs"}`)
	if single[900].Name != "svchost.exe" {
		t.Fatalf("expected single object JSON parse, got %+v", single)
	}
	tl := ParseWindowsTasklistCSV(`"svchost.exe","900","Services","0","12,340 K"`)
	if tl[900].Name != "svchost.exe" {
		t.Fatalf("expected tasklist CSV parse, got %+v", tl)
	}
}
