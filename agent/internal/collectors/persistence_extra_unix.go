//go:build !windows

package collectors

func collectPlatformPersistenceEntries() map[string]baselineEntry {
	return nil
}
