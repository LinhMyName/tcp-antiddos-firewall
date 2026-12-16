//go:build windows

package kernel

import (
	"fmt"
	"os/exec"
	"slices"
	"strings"
)

const winBatchChunkSize = 500

// syncWindowsFirewallBatched consolidates banned IPs/CIDRs into chunked Windows Firewall rules
// (500 targets per rule) instead of spawning 1 netsh process per IP (100x faster, zero rule explosion).
func syncWindowsFirewallBatched(targets []string) error {
	slices.Sort(targets)
	targets = slices.Compact(targets)

	if len(targets) == 0 {
		return exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
			"Get-NetFirewallRule -Name 'AntiDDoS_Batch_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule").Run()
	}

	var sb strings.Builder
	numChunks := (len(targets) + winBatchChunkSize - 1) / winBatchChunkSize
	for i := 0; i < numChunks; i++ {
		start := i * winBatchChunkSize
		end := min(len(targets), start+winBatchChunkSize)
		chunk := targets[start:end]
		quoted := make([]string, len(chunk))
		for j, ip := range chunk {
			quoted[j] = "'" + strings.ReplaceAll(ip, "'", "") + "'"
		}
		ruleName := fmt.Sprintf("AntiDDoS_Batch_%d", i)
		addrExpr := "@(" + strings.Join(quoted, ",") + ")"
		sb.WriteString(fmt.Sprintf(
			"if (Get-NetFirewallRule -Name '%s' -ErrorAction SilentlyContinue) { Set-NetFirewallRule -Name '%s' -RemoteAddress %s } else { New-NetFirewallRule -Name '%s' -DisplayName '%s' -Direction Inbound -Action Block -RemoteAddress %s | Out-Null }\n",
			ruleName, ruleName, addrExpr, ruleName, ruleName, addrExpr,
		))
	}
	// Remove excess stale chunk rules if ban list shrank
	sb.WriteString(fmt.Sprintf(
		"Get-NetFirewallRule -Name 'AntiDDoS_Batch_*' -ErrorAction SilentlyContinue | Where-Object { [int]($_.Name -replace 'AntiDDoS_Batch_','') -ge %d } | Remove-NetFirewallRule\n",
		numChunks,
	))

	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", sb.String())
	if err := cmd.Run(); err != nil {
		// Fallback to single netsh rule for small batches if PowerShell module is unavailable
		if len(targets) <= 200 {
			_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=AntiDDoS_Batch_0").Run()
			return exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
				"name=AntiDDoS_Batch_0", "dir=in", "action=block",
				"remoteip="+strings.Join(targets, ",")).Run()
		}
		return err
	}
	return nil
}
