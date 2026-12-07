//go:build !windows

package installer

func isTransientRenameErr(error) bool { return false }

func scheduleDeleteOnReboot(string) error { return nil }
