//go:build !windows

package kernel

func syncWindowsFirewallBatched(_ []string) error { return nil }
