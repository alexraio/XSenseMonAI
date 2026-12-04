package collectors

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

type winEventXML struct {
	System struct {
		EventID       uint32 `xml:"EventID"`
		EventRecordID uint64 `xml:"EventRecordID"`
		Channel       string `xml:"Channel"`
		Computer      string `xml:"Computer"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

var suspiciousPowerShellMarkers = []string{
	"-encodedcommand",
	"-enc ",
	"frombase64string",
	"invoke-expression",
	"downloadstring",
	"net.webclient",
	"invoke-webrequest",
	" -ep bypass",
	" -executionpolicy bypass",
	" -w hidden",
	" -windowstyle hidden",
}

// ParseWindowsEventsXML decodes concatenated `<Event>...</Event>` or wrapped `<Events>...</Events>` XML
// returned by `wevtutil qe`, returning normalized security events and the highest EventRecordID seen.
func ParseWindowsEventsXML(rawXML string, report discovery.DiscoveryReport, profile string) ([]schema.EndpointEvent, uint64) {
	trimmed := strings.TrimSpace(rawXML)
	if trimmed == "" {
		return nil, 0
	}

	// Wrap in a synthetic root if `wevtutil` returned bare concatenated `<Event>...</Event>` elements
	wrapped := trimmed
	if !strings.Contains(strings.ToLower(trimmed), "<events") {
		wrapped = "<Events>" + trimmed + "</Events>"
	}

	dec := xml.NewDecoder(strings.NewReader(wrapped))
	var events []schema.EndpointEvent
	var maxRecordID uint64

	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				break
			}
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok || !strings.EqualFold(se.Name.Local, "Event") {
			continue
		}

		var evXML winEventXML
		if err := dec.DecodeElement(&evXML, &se); err != nil {
			continue
		}
		if evXML.System.EventRecordID > maxRecordID {
			maxRecordID = evXML.System.EventRecordID
		}

		dataMap := make(map[string]string, len(evXML.EventData.Data))
		for _, d := range evXML.EventData.Data {
			if d.Name != "" {
				dataMap[d.Name] = strings.TrimSpace(d.Value)
			}
		}

		if mapped, ok := mapWindowsEvent(evXML.System.EventID, evXML.System.EventRecordID, evXML.System.Channel, dataMap, report, profile); ok {
			events = append(events, mapped)
		}
	}

	return events, maxRecordID
}

func mapWindowsEvent(
	eventID uint32,
	recordID uint64,
	channel string,
	data map[string]string,
	report discovery.DiscoveryReport,
	profile string,
) (schema.EndpointEvent, bool) {
	switch eventID {
	case 4625: // Failed Logon
		user := firstNonEmpty(data["TargetUserName"], data["SubjectUserName"])
		srcIP := cleanWinField(data["IpAddress"])
		ev := schema.NewBaseEvent(report.Host, report.Platform, report.HostIPs, report.HostMACs, profile, "auth", "windows_logon_failed", "medium", "failed")
		ev.User = user
		ev.SrcIP = srcIP
		ev.ProcessName = cleanWinField(data["ProcessName"])
		ev.RawLog = fmt.Sprintf("WinEvent 4625 (%s#%d): Failed logon user=%s src_ip=%s status=%s", channel, recordID, user, srcIP, data["Status"])
		return ev, true

	case 4720, 4722, 4732: // User Account Created / Enabled / Added to Local Group
		user := firstNonEmpty(data["TargetUserName"], data["MemberName"])
		ev := schema.NewBaseEvent(report.Host, report.Platform, report.HostIPs, report.HostMACs, profile, "auth", "windows_user_mod", "high", "modified")
		ev.User = user
		ev.RawLog = fmt.Sprintf("WinEvent %d (%s#%d): Account/group modification target=%s actor=%s", eventID, channel, recordID, user, data["SubjectUserName"])
		return ev, true

	case 4698: // Scheduled Task Created
		taskName := cleanWinField(data["TaskName"])
		ev := schema.NewBaseEvent(report.Host, report.Platform, report.HostIPs, report.HostMACs, profile, "persistence", "windows_scheduled_task_change", "high", "added")
		ev.User = cleanWinField(data["SubjectUserName"])
		ev.PersistenceKind = "scheduled_task"
		ev.PersistencePath = taskName
		ev.PersistenceChange = "added"
		ev.RawLog = fmt.Sprintf("WinEvent 4698 (%s#%d): Scheduled task created %s by %s", channel, recordID, taskName, ev.User)
		return ev, true

	case 7045: // New Service Installed
		svcName := cleanWinField(data["ServiceName"])
		imgPath := cleanWinField(data["ImagePath"])
		ev := schema.NewBaseEvent(report.Host, report.Platform, report.HostIPs, report.HostMACs, profile, "persistence", "windows_service_installed", "high", "added")
		ev.ProcessName = svcName
		ev.PersistenceKind = "windows_service"
		ev.PersistencePath = firstNonEmpty(imgPath, svcName)
		ev.PersistenceChange = "added"
		ev.RawLog = fmt.Sprintf("WinEvent 7045 (%s#%d): Service %s installed (%s)", channel, recordID, svcName, imgPath)
		return ev, true

	case 4104: // PowerShell Script Block Execution (Zero-Token edge filter for suspicious patterns only)
		script := data["ScriptBlockText"]
		lower := strings.ToLower(script)
		matched := false
		for _, marker := range suspiciousPowerShellMarkers {
			if strings.Contains(lower, marker) {
				matched = true
				break
			}
		}
		if !matched {
			return schema.EndpointEvent{}, false
		}
		snippet := strings.Join(strings.Fields(script), " ")
		if len(snippet) > 400 {
			snippet = snippet[:400] + "..."
		}
		ev := schema.NewBaseEvent(report.Host, report.Platform, report.HostIPs, report.HostMACs, profile, "auth", "windows_powershell_suspicious", "high", "exec")
		ev.ProcessName = "powershell.exe"
		ev.BinaryPath = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		ev.Cmdline = snippet
		ev.RawLog = fmt.Sprintf("WinEvent 4104 (%s#%d): Suspicious PowerShell block: %s", channel, recordID, snippet)
		return ev, true
	}

	return schema.EndpointEvent{}, false
}

func cleanWinField(v string) string {
	cleaned := strings.TrimSpace(v)
	if cleaned == "-" || cleaned == "::" {
		return ""
	}
	return cleaned
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if c := cleanWinField(v); c != "" {
			return c
		}
	}
	return ""
}
