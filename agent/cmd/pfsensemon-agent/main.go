// Command pfsensemon-agent is the cross-platform endpoint auditing collector for PfsenseMon.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/alexraio/pfsensemon/agent/internal/buffer"
	"github.com/alexraio/pfsensemon/agent/internal/collectors"
	"github.com/alexraio/pfsensemon/agent/internal/config"
	"github.com/alexraio/pfsensemon/agent/internal/discovery"
	"github.com/alexraio/pfsensemon/agent/internal/privacy"
	"github.com/alexraio/pfsensemon/agent/internal/schema"
	"github.com/alexraio/pfsensemon/agent/internal/shipper"
)

const agentVersion = "0.2.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	subcmd := os.Args[1]
	switch subcmd {
	case "version", "--version", "-v":
		fmt.Printf("pfsensemon-agent %s\n", agentVersion)
	case "discover":
		os.Exit(runDiscover(os.Args[2:]))
	case "run":
		os.Exit(runAgent(os.Args[2:]))
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand %q\n\n", subcmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`Usage: pfsensemon-agent <command> [flags]

Commands:
  discover   Probe OS/QNAP log sources, persistence targets, and socket capabilities
  run        Start endpoint auditing collectors and ship batches to Vector
  version    Print agent version`)
}

func runDiscover(args []string) int {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Optional path to agent.yaml")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Printf("Warning: config load failed (%v), using defaults", err)
		cfg = config.DefaultConfig()
	}
	report := discovery.Run(cfg)
	fmt.Print(report.FormatSummary())
	return 0
}

func runAgent(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to agent.yaml (optional if env vars are set)")
	profileOverride := fs.String("profile", "", "Override privacy_profile ('balanced' or 'minimal')")
	dryRun := fs.Bool("dry-run", false, "Collect and filter events locally without shipping to Vector")
	once := fs.Bool("once", false, "Run a single collection + flush cycle and exit")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("Configuration error: %v", err)
	}
	if *profileOverride != "" {
		cfg.PrivacyProfile = *profileOverride
		if err := cfg.Validate(); err != nil {
			log.Fatalf("Invalid --profile override: %v", err)
		}
	}

	report := discovery.Run(cfg)
	if cfg.StateDir == "" {
		cfg.StateDir = config.DefaultStateDir(report.IsPrivileged, report.Platform == "qnap")
	}

	queue, err := buffer.NewDiskQueue(cfg.StateDir, cfg.BufferMaxMB)
	if err != nil {
		log.Fatalf("Failed to initialize disk queue in %s: %v", cfg.StateDir, err)
	}

	vecShipper := shipper.NewVectorShipper(
		cfg.VectorURL,
		cfg.BearerToken,
		cfg.TLSInsecureSkipVerify,
		queue,
		*dryRun,
	)

	log.Printf(
		"pfsensemon-agent %s started (host=%s, platform=%s, privileged=%v, profile=%s, vector=%s, state_dir=%s)",
		agentVersion,
		report.Host,
		report.Platform,
		report.IsPrivileged,
		cfg.PrivacyProfile,
		cfg.VectorURL,
		cfg.StateDir,
	)
	for _, w := range report.Warnings {
		log.Printf("Discovery warning: %s", w)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	eventCh := make(chan schema.EndpointEvent, 512)
	emit := func(ev schema.EndpointEvent) {
		if privacy.ApplyProfile(&ev, cfg.PrivacyProfile) {
			select {
			case eventCh <- ev:
			default:
				log.Printf("Event channel full, dropping event %s/%s", ev.Category, ev.SubType)
			}
		}
	}

	persMonitor := collectors.NewPersistenceMonitor(cfg.StateDir, report, cfg.PrivacyProfile)
	sockDedup := collectors.NewSocketDeduplicator(cfg.SocketDedupWindowSeconds)

	// Emit initial heartbeat + baseline/delta persistence + socket snapshot
	if !cfg.IsCollectorDisabled("heartbeat") {
		emit(collectors.BuildHeartbeat(report, cfg.PrivacyProfile))
	}
	if !cfg.IsCollectorDisabled("persistence") {
		if evs, pErr := persMonitor.Scan(); pErr != nil {
			log.Printf("Persistence scan error: %v", pErr)
		} else {
			for _, ev := range evs {
				emit(ev)
			}
		}
	}
	if !cfg.IsCollectorDisabled("sockets") {
		samples := collectors.CollectSockets(ctx, report)
		for _, ev := range sockDedup.FilterAndConvert(samples, report, cfg.PrivacyProfile, time.Now().UTC()) {
			emit(ev)
		}
	}

	if *once {
		batch := drainChannel(eventCh)
		if *dryRun {
			log.Printf("[DRY-RUN] Collected %d filtered event(s).", len(batch))
			return 0
		}
		if err := vecShipper.Flush(ctx, batch); err != nil {
			log.Printf("Flush error (buffered=%d): %v", queue.Len(), err)
			return 1
		}
		log.Printf("Flushed %d event(s) cleanly.", len(batch))
		return 0
	}

	if !cfg.IsCollectorDisabled("auth") {
		authCh := make(chan schema.EndpointEvent, 256)
		collectors.StartAuthCollector(ctx, report, cfg.PrivacyProfile, authCh)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case ev := <-authCh:
					emit(ev)
				}
			}
		}()
	}

	flushTicker := time.NewTicker(time.Duration(cfg.FlushIntervalSeconds) * time.Second)
	hbTicker := time.NewTicker(time.Duration(cfg.HeartbeatIntervalSeconds) * time.Second)
	sockTicker := time.NewTicker(time.Duration(cfg.SocketPollIntervalSeconds) * time.Second)
	persTicker := time.NewTicker(time.Duration(cfg.PersistencePollIntervalSeconds) * time.Second)
	defer flushTicker.Stop()
	defer hbTicker.Stop()
	defer sockTicker.Stop()
	defer persTicker.Stop()

	var pending []schema.EndpointEvent
	for {
		select {
		case <-ctx.Done():
			pending = append(pending, drainChannel(eventCh)...)
			flushCtx, flushCancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := vecShipper.Flush(flushCtx, pending); err != nil {
				log.Printf("Final shutdown flush buffered %d queued event(s): %v", queue.Len(), err)
			}
			flushCancel()
			log.Println("pfsensemon-agent stopped cleanly.")
			return 0

		case ev := <-eventCh:
			pending = append(pending, ev)

		case <-hbTicker.C:
			if !cfg.IsCollectorDisabled("heartbeat") {
				emit(collectors.BuildHeartbeat(report, cfg.PrivacyProfile))
			}

		case <-sockTicker.C:
			if !cfg.IsCollectorDisabled("sockets") {
				samples := collectors.CollectSockets(ctx, report)
				for _, ev := range sockDedup.FilterAndConvert(samples, report, cfg.PrivacyProfile, time.Now().UTC()) {
					emit(ev)
				}
			}

		case <-persTicker.C:
			if !cfg.IsCollectorDisabled("persistence") {
				if evs, pErr := persMonitor.Scan(); pErr != nil {
					log.Printf("Persistence scan error: %v", pErr)
				} else {
					for _, ev := range evs {
						emit(ev)
					}
				}
			}

		case <-flushTicker.C:
			pending = append(pending, drainChannel(eventCh)...)
			if len(pending) == 0 && queue.Len() == 0 {
				continue
			}
			if *dryRun {
				log.Printf("[DRY-RUN] Collected %d event(s) in window.", len(pending))
				pending = nil
				continue
			}
			if err := vecShipper.Flush(ctx, pending); err != nil {
				log.Printf("Vector flush deferred (queued=%d): %v", queue.Len(), err)
			}
			pending = nil
		}
	}
}

func drainChannel(ch <-chan schema.EndpointEvent) []schema.EndpointEvent {
	var out []schema.EndpointEvent
	for {
		select {
		case ev := <-ch:
			out = append(out, ev)
		default:
			return out
		}
	}
}
