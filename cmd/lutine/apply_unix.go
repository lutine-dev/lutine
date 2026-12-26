//go:build unix

package main

import (
	"os"
	"os/exec"
	"syscall"
)

// isolateChildProcessGroup places the wrapped apply command in its own process group
// so a runner signaling the wrapper's process group (e.g. Atlantis cancel) does not
// deliver a duplicate interrupt directly to OpenTofu/Terraform alongside our forward.
func isolateChildProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func signalChildProcess(cmd *exec.Cmd, sig os.Signal) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if s, ok := sig.(syscall.Signal); ok {
		// Signal the child's isolated process group once.
		if err := syscall.Kill(-cmd.Process.Pid, s); err == nil {
			return
		}
	}
	_ = cmd.Process.Signal(sig)
}
