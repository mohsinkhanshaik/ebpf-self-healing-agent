package actions

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// maxOutput is how much of a command's output is kept for the error message.
const maxOutput = 512

// killGrace is how long a cancelled command's output pipes may stay open. A
// daemon the command left behind can hold them forever.
const killGrace = 2 * time.Second

// headBuffer keeps the first maxOutput bytes and discards the rest, so a
// chatty command cannot use up the agent's memory.
type headBuffer struct {
	buf       bytes.Buffer
	truncated bool
}

func (h *headBuffer) Write(p []byte) (int, error) {
	if room := maxOutput - h.buf.Len(); room > 0 {
		if len(p) > room {
			h.buf.Write(p[:room])
			h.truncated = true
		} else {
			h.buf.Write(p)
		}
	} else if len(p) > 0 {
		h.truncated = true
	}
	return len(p), nil
}

func (h *headBuffer) String() string {
	s := strings.TrimSpace(h.buf.String())
	if h.truncated {
		s += "..."
	}
	return s
}

// command prepares a command that runs in its own process group and is
// killed as a whole when ctx ends, including anything it started.
func command(ctx context.Context, env []string, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	cmd.WaitDelay = killGrace
	ownProcessGroup(cmd)
	return cmd
}

func commandError(ctx context.Context, name string, args []string, err error, output string) error {
	if ctx.Err() != nil {
		err = fmt.Errorf("%w (%v)", ctx.Err(), err)
	}
	return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, output)
}

func commandOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	var stderr headBuffer
	cmd := command(ctx, nil, name, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, commandError(ctx, name, args, err, stderr.String())
	}
	return out, nil
}

func runCommand(ctx context.Context, env []string, name string, args ...string) error {
	var out headBuffer
	cmd := command(ctx, env, name, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return commandError(ctx, name, args, err, out.String())
	}
	return nil
}
