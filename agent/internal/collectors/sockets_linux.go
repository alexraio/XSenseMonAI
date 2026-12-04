//go:build linux

package collectors

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
)

// CollectSockets inspects Linux/QNAP `/proc/net/{tcp,tcp6,udp,udp6}` and `/proc/<pid>/fd`.
func CollectSockets(_ context.Context, _ discovery.DiscoveryReport) []SocketSample {
	type procFile struct {
		path  string
		proto string
		isV6  bool
	}
	sources := []procFile{
		{path: "/proc/net/tcp", proto: "tcp", isV6: false},
		{path: "/proc/net/tcp6", proto: "tcp", isV6: true},
		{path: "/proc/net/udp", proto: "udp", isV6: false},
		{path: "/proc/net/udp6", proto: "udp", isV6: true},
	}

	var entries []ProcNetEntry
	for _, src := range sources {
		f, err := os.Open(src.path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if entry, ok := ParseProcNetLine(sc.Text(), src.proto, src.isV6); ok {
				entries = append(entries, entry)
			}
		}
		_ = f.Close()
	}
	if len(entries) == 0 {
		return nil
	}

	inodeToPID := buildSocketInodeMap()
	procCache := make(map[int]procMeta)
	var samples []SocketSample

	for _, e := range entries {
		action := ""
		if e.Proto == "tcp" {
			switch e.State {
			case "01": // ESTABLISHED
				action = "connect"
			case "0A": // LISTEN
				action = "listen"
			default:
				continue
			}
		} else if e.Proto == "udp" {
			if isLoopbackOrZero(e.DstIP) || e.DstPort == "0" {
				continue
			}
			action = "connect"
		}

		pid := inodeToPID[e.Inode]
		meta, cached := procCache[pid]
		if !cached && pid > 0 {
			meta = readProcMeta(pid)
			procCache[pid] = meta
		}

		samples = append(samples, SocketSample{
			Proto:       e.Proto,
			SrcIP:       e.SrcIP,
			SrcPort:     e.SrcPort,
			DstIP:       e.DstIP,
			DstPort:     e.DstPort,
			Action:      action,
			PID:         pid,
			ProcessName: meta.name,
			BinaryPath:  meta.exe,
			User:        meta.user,
			Cmdline:     meta.cmdline,
		})
	}
	return samples
}

type procMeta struct {
	name    string
	exe     string
	cmdline string
	user    string
}

func buildSocketInodeMap() map[string]int {
	result := make(map[string]int)
	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return result
	}
	for _, entry := range procEntries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", entry.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			// Gracefully skip root-owned PIDs in unprivileged mode
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
				inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
				result[inode] = pid
			}
		}
	}
	return result
}

func readProcMeta(pid int) procMeta {
	base := filepath.Join("/proc", strconv.Itoa(pid))
	var meta procMeta

	if comm, err := os.ReadFile(filepath.Join(base, "comm")); err == nil {
		meta.name = strings.TrimSpace(string(comm))
	}
	if exe, err := os.Readlink(filepath.Join(base, "exe")); err == nil {
		meta.exe = strings.TrimSpace(exe)
		if meta.name == "" {
			meta.name = filepath.Base(meta.exe)
		}
	}
	if cmdRaw, err := os.ReadFile(filepath.Join(base, "cmdline")); err == nil {
		parts := strings.Split(string(cmdRaw), "\x00")
		clean := make([]string, 0, len(parts))
		for _, p := range parts {
			if p != "" {
				clean = append(clean, p)
			}
		}
		meta.cmdline = strings.Join(clean, " ")
	}
	if info, err := os.Stat(base); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
			uidStr := fmt.Sprintf("%d", st.Uid)
			if u, uErr := user.LookupId(uidStr); uErr == nil {
				meta.user = u.Username
			} else {
				meta.user = uidStr
			}
		}
	}
	return meta
}
