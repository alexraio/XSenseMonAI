package discovery

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/alexraio/pfsensemon/agent/internal/config"
)

func TestRunWithProbeQNAPAndLinux(t *testing.T) {
	qnapRoot := t.TempDir()
	for _, rel := range []string{"etc/config/uLinux.conf", "etc/logs/event.log", "etc/config/crontab"} {
		full := filepath.Join(qnapRoot, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("test"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	rep := RunWithProbe(config.DefaultConfig(), "linux", qnapRoot, true)
	if rep.Platform != "qnap" {
		t.Fatalf("expected qnap platform, got %s", rep.Platform)
	}
	if len(rep.AuthLogPaths) != 1 || rep.AuthLogPaths[0] != "/etc/logs/event.log" {
		t.Fatalf("unexpected QNAP auth logs: %+v", rep.AuthLogPaths)
	}
	if len(rep.PersistenceTargets) == 0 || rep.PersistenceTargets[0].Kind != "qnap_crontab" {
		t.Fatalf("expected qnap_crontab persistence target, got %+v", rep.PersistenceTargets)
	}

	linRoot := t.TempDir()
	for _, rel := range []string{"var/log/auth.log", "etc/systemd/system"} {
		full := filepath.Join(linRoot, rel)
		if rel == "etc/systemd/system" {
			if err := os.MkdirAll(full, 0o755); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte("test"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	repLin := RunWithProbe(config.DefaultConfig(), "linux", linRoot, false)
	if repLin.Platform != "linux" {
		t.Fatalf("expected linux platform, got %s", repLin.Platform)
	}
	if len(repLin.Warnings) == 0 {
		t.Fatal("expected unprivileged degraded-mode warning")
	}
}


func TestRunWithProbeWindowsPrivilegedVsDegraded(t *testing.T) {
	winPriv := RunWithProbe(config.DefaultConfig(), "windows", t.TempDir(), true)
	if winPriv.Platform != "windows" || !winPriv.UseWindowsEventLog {
		t.Fatalf("expected windows event log discovery, got %+v", winPriv)
	}
	if winPriv.SocketSource != "windows_netstat_cim" || len(winPriv.WindowsEventChannels) != 3 {
		t.Fatalf("unexpected privileged windows discovery: %+v", winPriv)
	}

	winUser := RunWithProbe(config.DefaultConfig(), "windows", t.TempDir(), false)
	if len(winUser.WindowsEventChannels) != 2 || len(winUser.Warnings) < 2 {
		t.Fatalf("expected degraded Security channel warning on unprivileged windows, got %+v", winUser)
	}
}
