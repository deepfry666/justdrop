//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

const (
	mbOK            = 0x00000000
	mbIconError     = 0x00000010
	mbSetForeground = 0x00010000
)

var procMessageBoxW = syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")

func notifySilentError(title, msg string) {
	tPtr, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return
	}
	mPtr, err := syscall.UTF16PtrFromString(msg)
	if err != nil {
		return
	}
	_, _, _ = procMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(mPtr)),
		uintptr(unsafe.Pointer(tPtr)),
		uintptr(mbOK|mbIconError|mbSetForeground),
	)
}
