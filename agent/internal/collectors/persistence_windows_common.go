package collectors

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"io"
	"strings"
)

// ParseWindowsRegQueryOutput parses `reg query <key>` lines into `<key>\<ValueName> -> sha256`.
func ParseWindowsRegQueryOutput(output string, rootKey string) map[string]string {
	entries := make(map[string]string)
	for _, rawLine := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(strings.ToUpper(trimmed), "HKEY_") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			continue
		}
		// Find REG_* type token so value names with spaces are preserved if any
		regIdx := -1
		for i, f := range fields {
			if strings.HasPrefix(strings.ToUpper(f), "REG_") {
				regIdx = i
				break
			}
		}
		if regIdx <= 0 || regIdx >= len(fields)-1 {
			continue
		}
		valName := strings.Join(fields[:regIdx], " ")
		valData := strings.Join(fields[regIdx+1:], " ")
		keyPath := strings.TrimRight(rootKey, `\`) + `\` + valName
		entries[keyPath] = hashStringSHA256(valData)
	}
	return entries
}

// ParseWindowsSchtasksCSV parses `schtasks /query /fo CSV /nh` while excluding standard
// `\Microsoft\Windows\*` tasks to prevent OS maintenance noise.
func ParseWindowsSchtasksCSV(output string) map[string]string {
	entries := make(map[string]string)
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
		taskName := strings.TrimSpace(rec[0])
		if taskName == "" || strings.EqualFold(taskName, "TaskName") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(taskName), `\microsoft\windows\`) {
			continue
		}
		status := ""
		if len(rec) >= 3 {
			status = strings.TrimSpace(rec[2])
		}
		entries["task:"+taskName] = hashStringSHA256(taskName + "|" + status)
	}
	return entries
}

func hashStringSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
