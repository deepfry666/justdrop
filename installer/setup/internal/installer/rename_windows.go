//go:build windows

package installer

import (
	"errors"
	"syscall"
)

const (
	winErrAccessDenied     = syscall.Errno(5)
	winErrSharingViolation = syscall.Errno(32)
	winErrLockViolation    = syscall.Errno(33)
)

func isTransientRenameErr(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno == winErrAccessDenied || errno == winErrSharingViolation || errno == winErrLockViolation
	}
	return false
}
