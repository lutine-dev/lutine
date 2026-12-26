//go:build !unix

package main

import (
	"os"
	"os/exec"
)

func isolateChildProcessGroup(_ *exec.Cmd) {}

func signalChildProcess(cmd *exec.Cmd, sig os.Signal) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(sig)
}
