package collectors

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"strconv"
	"strings"
)

// WindowsProcessInfo holds metadata resolved from Win32_Process or tasklist.
type WindowsProcessInfo struct {
	ProcessId      int    `json:"ProcessId"`
	Name           string `json:"Name"`
	ExecutablePath string `json:"ExecutablePath"`
	CommandLine    string `json:"CommandLine"`
}

// ParseWindowsNetstatOutput parses `netstat -ano` IPv4/IPv6 TCP & UDP rows into SocketSamples.
func ParseWindowsNetstatOutput(output string) []SocketSample {
	var samples []SocketSample
	for _, rawLine := range strings.Split(output, "\n") {
		fields := strings.Fields(strings.TrimSpace(rawLine))
		if len(fields) < 4 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}

		srcIP, srcPort, ok1 := splitHostPortFlexible(fields[1])
		if !ok1 {
			continue
		}

		if proto == "tcp" && len(fields) >= 5 {
			state := strings.ToUpper(fields[3])
			pid, err := strconv.Atoi(fields[4])
			if err != nil {
				continue
			}
			switch state {
			case "LISTENING":
				samples = append(samples, SocketSample{
					Proto:   "tcp",
					SrcIP:   srcIP,
					SrcPort: srcPort,
					Action:  "listen",
					PID:     pid,
				})
			case "ESTABLISHED":
				dstIP, dstPort, ok2 := splitHostPortFlexible(fields[2])
				if !ok2 || isLoopbackOrZero(dstIP) {
					continue
				}
				samples = append(samples, SocketSample{
					Proto:   "tcp",
					SrcIP:   srcIP,
					SrcPort: srcPort,
					DstIP:   dstIP,
					DstPort: dstPort,
					Action:  "connect",
					PID:     pid,
				})
			}
		} else if proto == "udp" {
			dstToken := fields[2]
			pid, err := strconv.Atoi(fields[3])
			if err != nil {
				continue
			}
			if dstToken == "*:*" {
				samples = append(samples, SocketSample{
					Proto:   "udp",
					SrcIP:   srcIP,
					SrcPort: srcPort,
					Action:  "listen",
					PID:     pid,
				})
				continue
			}
			dstIP, dstPort, ok2 := splitHostPortFlexible(dstToken)
			if ok2 && !isLoopbackOrZero(dstIP) && dstPort != "0" {
				samples = append(samples, SocketSample{
					Proto:   "udp",
					SrcIP:   srcIP,
					SrcPort: srcPort,
					DstIP:   dstIP,
					DstPort: dstPort,
					Action:  "connect",
					PID:     pid,
				})
			}
		}
	}
	return samples
}

// ParseWindowsProcessJSON parses JSON array or single JSON object emitted by PowerShell ConvertTo-Json.
func ParseWindowsProcessJSON(rawJSON string) map[int]WindowsProcessInfo {
	out := make(map[int]WindowsProcessInfo)
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return out
	}

	if strings.HasPrefix(trimmed, "[") {
		var list []WindowsProcessInfo
		if err := json.Unmarshal([]byte(trimmed), &list); err == nil {
			for _, item := range list {
				if item.ProcessId > 0 {
					out[item.ProcessId] = item
				}
			}
		}
		return out
	}

	if strings.HasPrefix(trimmed, "{") {
		var single WindowsProcessInfo
		if err := json.Unmarshal([]byte(trimmed), &single); err == nil && single.ProcessId > 0 {
			out[single.ProcessId] = single
		}
	}
	return out
}

// ParseWindowsTasklistCSV provides a fallback process map from `tasklist /FO CSV /NH`.
func ParseWindowsTasklistCSV(output string) map[int]WindowsProcessInfo {
	out := make(map[int]WindowsProcessInfo)
	r := csv.NewReader(strings.NewReader(output))
	r.FieldsPerRecord = -1
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(rec) < 2 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(rec[1]))
		if err != nil || pid <= 0 {
			continue
		}
		out[pid] = WindowsProcessInfo{
			ProcessId: pid,
			Name:      strings.TrimSpace(rec[0]),
		}
	}
	return out
}

// EnrichWindowsSocketSamples attaches process name, executable path, and cmdline per PID.
func EnrichWindowsSocketSamples(samples []SocketSample, procs map[int]WindowsProcessInfo) {
	for i := range samples {
		if info, ok := procs[samples[i].PID]; ok {
			if info.Name != "" {
				samples[i].ProcessName = info.Name
			}
			if info.ExecutablePath != "" {
				samples[i].BinaryPath = info.ExecutablePath
			}
			if info.CommandLine != "" {
				samples[i].Cmdline = info.CommandLine
			}
		}
	}
}
