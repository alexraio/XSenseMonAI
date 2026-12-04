package collectors

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

// SocketSample represents one observed OS socket attributed to a local process.
type SocketSample struct {
	Proto       string
	SrcIP       string
	SrcPort     string
	DstIP       string
	DstPort     string
	Action      string // "connect" | "listen"
	PID         int
	ProcessName string
	BinaryPath  string
	User        string
	Cmdline     string
}

// SocketDeduplicator suppresses identical outbound socket tuples within a TTL window
// and baselines initial LISTEN sockets so only newly exposed network listeners alert.
type SocketDeduplicator struct {
	mu                sync.Mutex
	ttl               time.Duration
	lastObs           map[string]time.Time
	listenInitialized bool
	knownListeners    map[string]bool
}

// NewSocketDeduplicator creates a deduplication cache with `ttlSeconds` (default 60s).
func NewSocketDeduplicator(ttlSeconds int) *SocketDeduplicator {
	if ttlSeconds <= 0 {
		ttlSeconds = 60
	}
	return &SocketDeduplicator{
		ttl:            time.Duration(ttlSeconds) * time.Second,
		lastObs:        make(map[string]time.Time),
		knownListeners: make(map[string]bool),
	}
}

// FilterAndConvert deduplicates `samples` at `now` and returns normalized EndpointEvents.
func (d *SocketDeduplicator) FilterAndConvert(
	samples []SocketSample,
	report discovery.DiscoveryReport,
	profile string,
	now time.Time,
) []schema.EndpointEvent {
	d.mu.Lock()
	defer d.mu.Unlock()

	// Prune expired entries
	for k, ts := range d.lastObs {
		if now.Sub(ts) >= d.ttl {
			delete(d.lastObs, k)
		}
	}

	var events []schema.EndpointEvent
	for _, s := range samples {
		if s.DstIP == "" && s.Action != "listen" {
			continue
		}
		if isLoopbackOrZero(s.DstIP) && s.Action != "listen" {
			continue
		}

		procKey := s.BinaryPath
		if procKey == "" {
			procKey = s.ProcessName
		}

		subType := "outbound_socket"
		sev := "info"

		if s.Action == "listen" {
			listenKey := fmt.Sprintf("%s|%s|%s|%s", procKey, s.SrcIP, s.SrcPort, strings.ToLower(s.Proto))
			if !d.listenInitialized {
				if d.knownListeners[listenKey] {
					continue
				}
				d.knownListeners[listenKey] = true
				subType = "listen_baseline"
				sev = "info"
			} else {
				if d.knownListeners[listenKey] {
					continue
				}
				d.knownListeners[listenKey] = true
				if isLoopbackOnly(s.SrcIP) {
					subType = "listen_loopback"
					sev = "info"
				} else {
					subType = "listen_new"
					sev = "high"
				}
			}
		} else {
			key := fmt.Sprintf("%s|%d|%s|%s|%s|%s", procKey, s.PID, s.DstIP, s.DstPort, s.Proto, s.Action)
			if prev, exists := d.lastObs[key]; exists && now.Sub(prev) < d.ttl {
				continue
			}
			d.lastObs[key] = now
		}

		ev := schema.NewBaseEvent(report.Host, report.Platform, report.HostIPs, report.HostMACs, profile, "network_socket", subType, sev, s.Action)
		ev.ProcessName = s.ProcessName
		ev.BinaryPath = s.BinaryPath
		ev.PID = s.PID
		ev.User = s.User
		ev.Cmdline = s.Cmdline
		ev.SrcIP = s.SrcIP
		ev.SrcPort = s.SrcPort
		ev.DstIP = s.DstIP
		ev.DstPort = s.DstPort
		ev.Proto = strings.ToLower(s.Proto)
		events = append(events, ev)
	}
	d.listenInitialized = true
	return events
}

func isLoopbackOnly(ip string) bool {
	cleaned := strings.TrimSpace(ip)
	if strings.EqualFold(cleaned, "localhost") {
		return true
	}
	if parsed := net.ParseIP(cleaned); parsed != nil {
		return parsed.IsLoopback()
	}
	return strings.HasPrefix(cleaned, "127.") || cleaned == "::1"
}

func isLoopbackOrZero(ip string) bool {
	return ip == "" || ip == "0.0.0.0" || ip == "::" || strings.HasPrefix(ip, "127.") || ip == "::1"
}

// ProcNetEntry holds a parsed socket row from Linux `/proc/net/{tcp,tcp6,udp,udp6}`.
type ProcNetEntry struct {
	Proto   string
	SrcIP   string
	SrcPort string
	DstIP   string
	DstPort string
	State   string
	Inode   string
}

// ParseProcNetLine parses a single data line from `/proc/net/tcp` or `/proc/net/udp`.
func ParseProcNetLine(line string, proto string, isV6 bool) (ProcNetEntry, bool) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 10 || fields[0] == "sl" {
		return ProcNetEntry{}, false
	}
	srcIP, srcPort, ok1 := parseProcAddrPort(fields[1], isV6)
	dstIP, dstPort, ok2 := parseProcAddrPort(fields[2], isV6)
	if !ok1 || !ok2 {
		return ProcNetEntry{}, false
	}
	return ProcNetEntry{
		Proto:   proto,
		SrcIP:   srcIP,
		SrcPort: srcPort,
		DstIP:   dstIP,
		DstPort: dstPort,
		State:   fields[3],
		Inode:   fields[9],
	}, true
}

func parseProcAddrPort(token string, isV6 bool) (string, string, bool) {
	parts := strings.Split(token, ":")
	if len(parts) != 2 {
		return "", "", false
	}
	portVal, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return "", "", false
	}
	hexIP := parts[0]
	if !isV6 && len(hexIP) == 8 {
		val, err := strconv.ParseUint(hexIP, 16, 32)
		if err != nil {
			return "", "", false
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(val))
		return net.IPv4(b[0], b[1], b[2], b[3]).String(), strconv.Itoa(int(portVal)), true
	}
	if isV6 && len(hexIP) == 32 {
		var ipBytes [16]byte
		for i := 0; i < 4; i++ {
			chunk, err := strconv.ParseUint(hexIP[i*8:(i+1)*8], 16, 32)
			if err != nil {
				return "", "", false
			}
			binary.LittleEndian.PutUint32(ipBytes[i*4:(i+1)*4], uint32(chunk))
		}
		return net.IP(ipBytes[:]).String(), strconv.Itoa(int(portVal)), true
	}
	return "", "", false
}

// ParseLsofOutput parses `lsof -nP -i -F pcnPTuL` machine-readable output into SocketSamples.
func ParseLsofOutput(output string) []SocketSample {
	var samples []SocketSample
	var curPID int
	var curProc, curUser string
	var curProto, curName, curState string

	flushFD := func() {
		if curName != "" {
			if sample, ok := parseLsofEndpoint(curName, curPID, curProc, curUser, curProto, curState); ok {
				samples = append(samples, sample)
			}
		}
		curProto = ""
		curName = ""
		curState = ""
	}

	for _, rawLine := range strings.Split(output, "\n") {
		if len(rawLine) < 2 {
			continue
		}
		tag := rawLine[0]
		val := rawLine[1:]

		switch tag {
		case 'p':
			flushFD()
			curPID, _ = strconv.Atoi(val)
			curProc = ""
			curUser = ""
		case 'c':
			curProc = val
		case 'L':
			curUser = val
		case 'f':
			flushFD()
		case 'P':
			curProto = strings.ToLower(val)
		case 'n':
			curName = val
		case 'T':
			if strings.HasPrefix(val, "ST=") {
				curState = strings.TrimPrefix(val, "ST=")
			}
		}
	}
	flushFD()
	return samples
}

func parseLsofEndpoint(val string, pid int, proc, user, proto, state string) (SocketSample, bool) {
	if proto == "" {
		proto = "tcp"
	}
	if strings.Contains(val, "->") {
		parts := strings.SplitN(val, "->", 2)
		srcIP, srcPort, ok1 := splitHostPortFlexible(parts[0])
		dstIP, dstPort, ok2 := splitHostPortFlexible(parts[1])
		if !ok1 || !ok2 {
			return SocketSample{}, false
		}
		return SocketSample{
			Proto:       proto,
			SrcIP:       srcIP,
			SrcPort:     srcPort,
			DstIP:       dstIP,
			DstPort:     dstPort,
			Action:      "connect",
			PID:         pid,
			ProcessName: proc,
			User:        user,
		}, true
	}

	if strings.EqualFold(state, "LISTEN") {
		srcIP, srcPort, ok := splitHostPortFlexible(val)
		if !ok {
			return SocketSample{}, false
		}
		return SocketSample{
			Proto:       proto,
			SrcIP:       srcIP,
			SrcPort:     srcPort,
			Action:      "listen",
			PID:         pid,
			ProcessName: proc,
			User:        user,
		}, true
	}
	return SocketSample{}, false
}

func splitHostPortFlexible(token string) (string, string, bool) {
	cleaned := strings.TrimSpace(token)
	if cleaned == "" {
		return "", "", false
	}
	if strings.HasPrefix(cleaned, "*:") {
		return "0.0.0.0", strings.TrimPrefix(cleaned, "*:"), true
	}
	if strings.HasPrefix(cleaned, "[") {
		end := strings.Index(cleaned, "]")
		if end > 0 && len(cleaned) > end+2 && cleaned[end+1] == ':' {
			return cleaned[1:end], cleaned[end+2:], true
		}
	}
	lastColon := strings.LastIndex(cleaned, ":")
	if lastColon <= 0 || lastColon == len(cleaned)-1 {
		return "", "", false
	}
	return cleaned[:lastColon], cleaned[lastColon+1:], true
}
