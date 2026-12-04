//go:build linux

package collectors

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/alexraio/pfsensemon/agent/internal/discovery"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
)

// StartAuthCollector tails discovered Linux/QNAP auth logs and optionally journalctl.
func StartAuthCollector(ctx context.Context, report discovery.DiscoveryReport, profile string, out chan<- schema.EndpointEvent) {
	if report.UseJournald {
		go streamJournald(ctx, report, profile, out)
	}
	for _, logPath := range report.AuthLogPaths {
		p := logPath
		go tailAuthFile(ctx, p, report, profile, out)
	}
}

func streamJournald(ctx context.Context, report discovery.DiscoveryReport, profile string, out chan<- schema.EndpointEvent) {
	cmd := exec.CommandContext(
		ctx,
		"journalctl",
		"-f",
		"-n", "0",
		"-o", "short-iso",
		"-u", "ssh",
		"-u", "sshd",
		"-t", "sudo",
		"-t", "sshd",
		"-t", "useradd",
		"-t", "usermod",
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		return
	}
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		if ev, ok := ParseAuthLogLine(scanner.Text(), report, profile); ok {
			select {
			case out <- ev:
			case <-ctx.Done():
				_ = cmd.Wait()
				return
			}
		}
	}
	_ = cmd.Wait()
}

func tailAuthFile(ctx context.Context, path string, report discovery.DiscoveryReport, profile string, out chan<- schema.EndpointEvent) {
	var offset int64
	var lastInode uint64

	if info, err := os.Stat(path); err == nil {
		offset = info.Size()
		lastInode = inodeOf(info)
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			info, err := os.Stat(filepath.Clean(path))
			if err != nil {
				continue
			}
			curInode := inodeOf(info)
			if curInode != lastInode || info.Size() < offset {
				offset = 0
				lastInode = curInode
			}
			if info.Size() == offset {
				continue
			}
			f, err := os.Open(path)
			if err != nil {
				continue
			}
			if _, err := f.Seek(offset, io.SeekStart); err == nil {
				reader := bufio.NewReader(f)
				for {
					line, readErr := reader.ReadString('\n')
					if len(line) > 0 {
						offset += int64(len(line))
						if ev, ok := ParseAuthLogLine(line, report, profile); ok {
							select {
							case out <- ev:
							case <-ctx.Done():
								_ = f.Close()
								return
							}
						}
					}
					if readErr != nil {
						break
					}
				}
			}
			_ = f.Close()
		}
	}
}

func inodeOf(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return st.Ino
	}
	return 0
}
