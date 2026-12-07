//go:build !windows

package installer

func isTransientRenameErr(error) bool { return false }
