//go:build !unix

package actions

import "os/exec"

func ownProcessGroup(*exec.Cmd) {}
