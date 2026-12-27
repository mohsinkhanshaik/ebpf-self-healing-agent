//go:build unix && !linux

package actions

import (
	"errors"
	"fmt"
	"syscall"
)

// killPID signals a process. A process that is already gone is not an error.
func killPID(pid, sig int, _ string) error {
	if pid <= 1 {
		return fmt.Errorf("refusing to signal pid %d", pid)
	}
	if err := syscall.Kill(pid, syscall.Signal(sig)); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("kill %d: %w", pid, err)
	}
	return nil
}
