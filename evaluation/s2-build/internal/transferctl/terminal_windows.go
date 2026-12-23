//go:build windows

package transferctl

import (
	"io"
	"os"

	"golang.org/x/sys/windows"
)

func enableTerminalMode(input io.Reader, output io.Writer) (func(), error) {
	in, inOK := input.(*os.File)
	out, outOK := output.(*os.File)
	if !inOK || !outOK {
		return func() {}, nil
	}
	inHandle, outHandle := windows.Handle(in.Fd()), windows.Handle(out.Fd())
	var inMode, outMode uint32
	if err := windows.GetConsoleMode(inHandle, &inMode); err != nil {
		return func() {}, nil
	}
	if err := windows.GetConsoleMode(outHandle, &outMode); err != nil {
		return func() {}, nil
	}
	newIn := inMode &^ (windows.ENABLE_LINE_INPUT | windows.ENABLE_ECHO_INPUT)
	newIn |= windows.ENABLE_PROCESSED_INPUT | windows.ENABLE_VIRTUAL_TERMINAL_INPUT
	newOut := outMode | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	if err := windows.SetConsoleMode(inHandle, newIn); err != nil {
		return func() {}, err
	}
	if err := windows.SetConsoleMode(outHandle, newOut); err != nil {
		_ = windows.SetConsoleMode(inHandle, inMode)
		return func() {}, err
	}
	return func() { _ = windows.SetConsoleMode(inHandle, inMode); _ = windows.SetConsoleMode(outHandle, outMode) }, nil
}
