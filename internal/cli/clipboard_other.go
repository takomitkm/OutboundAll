//go:build !windows

package cli

func copyToClipboard(string) bool { return false }
