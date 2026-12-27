//go:build !unix

package actions

import "errors"

// killPID is unsupported off Unix; the agent itself only runs on Linux, but
// the engine and replay mode build everywhere.
func killPID(int, int, string) error {
	return errors.New("kill_process is only supported on Unix")
}
