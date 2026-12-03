//go:build windows

package lockfile

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32       = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx = kernel32.NewProc("LockFileEx")
)

const (
	lockExclusiveFlag   = 0x2
	unlockFlag          = 0x1
	lockFailImmediately = 0x1
)

// lockExclusive takes an exclusive byte-range lock over the whole file through
// kernel32!LockFileEx. Pure stdlib (syscall + unsafe); golang.org/x/sys would be
// a dependency for a single call.
//
// No package-level mutex: serializing LockFileEx calls through one mutex turns
// a blocking Acquire into a deadlock -- the second acquirer holds the mutex
// while blocked in LockFileEx, so the first holder cannot reach UnlockFileEx.
func lockExclusive(f *os.File) error {
	h := syscall.Handle(f.Fd())
	var ol syscall.Overlapped
	r1, _, callErr := procLockFileEx.Call(
		uintptr(h),
		uintptr(lockExclusiveFlag),
		0,
		uintptr(0xFFFFFFFF),
		uintptr(0xFFFFFFFF),
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return callErr
		}
		return syscall.EACCES
	}
	return nil
}

// lockExclusiveNowait uses LOCKFILE_FAIL_IMMEDIATELY: contention returns
// ErrLocked promptly instead of waiting.
func lockExclusiveNowait(f *os.File) error {
	h := syscall.Handle(f.Fd())
	var ol syscall.Overlapped
	r1, _, _ := procLockFileEx.Call(
		uintptr(h),
		uintptr(lockExclusiveFlag|lockFailImmediately),
		0,
		uintptr(0xFFFFFFFF),
		uintptr(0xFFFFFFFF),
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		// Contention is ERROR_LOCK_VIOLATION; rarer failures (bad handle,
		// disk) are also reported as ErrLocked, which is the safe direction
		// for a single-instance guard.
		return ErrLocked
	}
	return nil
}

func unlock(f *os.File) error {
	h := syscall.Handle(f.Fd())
	var ol syscall.Overlapped
	r1, _, callErr := procLockFileEx.Call(
		uintptr(h),
		uintptr(unlockFlag),
		0,
		uintptr(0xFFFFFFFF),
		uintptr(0xFFFFFFFF),
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return callErr
		}
		return syscall.EACCES
	}
	return nil
}
