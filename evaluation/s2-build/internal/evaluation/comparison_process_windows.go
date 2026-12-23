//go:build windows

package evaluation

import (
	"os/exec"
	"syscall"
)

func configureComparisonProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}
