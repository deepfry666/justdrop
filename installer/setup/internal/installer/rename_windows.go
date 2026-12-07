//go:build windows

package installer

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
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

// scheduleDeleteOnReboot registers path with Windows PendingFileRenameOperations
// (MOVEFILE_DELAY_UNTIL_REBOOT) so an in-use module (such as JustDrop.ShellExt.dll
// mapped by explorer.exe) is guaranteed to be removed on the next reboot.
func scheduleDeleteOnReboot(path string) error {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(ptr, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}
