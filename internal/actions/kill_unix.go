//go:build unix

package actions

import (
	"errors"
	"fmt"
	"syscall"
)

// killPID signals a process. A process that is already gone is not an error.
func killPID(pid, sig int) error {
	if err := syscall.Kill(pid, syscall.Signal(sig)); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("kill %d: %w", pid, err)
	}
	return nil
}
