//go:build !windows

package transferctl

import "io"

func enableTerminalMode(input io.Reader, output io.Writer) (func(), error) { return func() {}, nil }
