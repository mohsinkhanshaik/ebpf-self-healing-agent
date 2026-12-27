package actions

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// killPID signals the process an event was about. A process that is already
// gone is not an error. If the PID now belongs to a process with another
// name, it was reused, and that process is left alone: a pidfd pins the
// process while its name is checked, so there is no window in between.
func killPID(pid, sig int, comm string) error {
	if pid <= 1 || pid == os.Getpid() {
		return fmt.Errorf("refusing to signal pid %d", pid)
	}
	send := func() error { return syscall.Kill(pid, syscall.Signal(sig)) }
	// Fails for a thread ID (crash_signal names the thread) and on kernels
	// before 5.3; the name check still applies then.
	if fd, err := unix.PidfdOpen(pid, 0); err == nil {
		defer unix.Close(fd)
		send = func() error { return unix.PidfdSendSignal(fd, unix.Signal(sig), nil, 0) }
	} else if errors.Is(err, unix.ESRCH) {
		return nil
	}
	if comm != "" {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH) {
			return nil
		}
		if now := strings.TrimSuffix(string(b), "\n"); err == nil && now != comm {
			return fmt.Errorf("pid %d is now %q, not %q: not signalling it", pid, now, comm)
		}
	}
	if err := send(); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("kill %d: %w", pid, err)
	}
	return nil
}
