//go:build !windows

package evaluation

import "os/exec"

func configureComparisonProcess(cmd *exec.Cmd) {}
