//go:build windows

package storageutil

import (
	"errors"
	"fmt"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Short-lived readers and antivirus scans can temporarily deny Windows rename.
// Retry only these native errors and retain the original paths/permissions.
const windowsReplaceRetryWindow = 750 * time.Millisecond

func atomicReplace(source, destination string) error {
	return atomicReplaceWindows(source, destination, replaceWithSharedReaders)
}

func atomicReplaceWindows(source, destination string, sharedRename func(*uint16, []byte) error) error {
	from, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return fmt.Errorf("encode replacement source: %w", err)
	}
	to, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return fmt.Errorf("encode replacement destination: %w", err)
	}
	// Windows 10 RS1+ supports atomic replacement while shared-delete readers
	// retain the previous generation. MoveFileEx alone cannot replace that open
	// destination even when every reader permits deletion.
	absoluteDestination, err := filepath.Abs(destination)
	if err != nil {
		return fmt.Errorf("resolve replacement destination: %w", err)
	}
	name, err := windows.UTF16FromString(absoluteDestination)
	if err != nil {
		return fmt.Errorf("encode replacement destination: %w", err)
	}
	var layout windowsRenameInfo
	nameOffset := int(unsafe.Offsetof(layout.FileName))
	buffer := make([]byte, nameOffset+len(name)*2)
	info := (*windowsRenameInfo)(unsafe.Pointer(&buffer[0]))
	info.Flags = windows.FILE_RENAME_REPLACE_IF_EXISTS | windows.FILE_RENAME_POSIX_SEMANTICS
	info.FileNameLength = uint32((len(name) - 1) * 2)
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&buffer[nameOffset])), len(name)), name)
	legacy := false
	deadline := time.Now().Add(windowsReplaceRetryWindow)
	delay := 5 * time.Millisecond
	for {
		if !legacy {
			err = sharedRename(from, buffer)
			if errors.Is(err, windows.ERROR_INVALID_PARAMETER) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) || errors.Is(err, windows.ERROR_CALL_NOT_IMPLEMENTED) {
				// Older Windows versions and filesystems can lack these flags.
				// The fallback still preserves the destination on failure.
				legacy = true
			}
		}
		if legacy {
			err = windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		}
		if err == nil {
			return nil
		}
		transient := errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			if attrs, attrErr := windows.GetFileAttributes(to); attrErr == nil && attrs&(windows.FILE_ATTRIBUTE_READONLY|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
				transient = false
			}
		}
		remaining := time.Until(deadline)
		if !transient || remaining <= 0 {
			return fmt.Errorf("replace %s with %s: %w", destination, source, err)
		}
		if delay > remaining {
			delay = remaining
		}
		time.Sleep(delay)
		if delay < 50*time.Millisecond {
			delay *= 2
			if delay > 50*time.Millisecond {
				delay = 50 * time.Millisecond
			}
		}
	}
}

// windowsRenameInfo matches FILE_RENAME_INFO in the Windows SDK and the
// fileRenameInformation layout in x/sys/windows' native rename tests. The name
// follows the header in UTF-16; FileNameLength excludes its trailing NUL.
type windowsRenameInfo struct {
	Flags          uint32
	RootDirectory  windows.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

func replaceWithSharedReaders(source *uint16, buffer []byte) error {
	// Request only permission to rename. The caller already synced and closed
	// the source. No data writes, attribute changes or ACL overrides occur here.
	handle, err := windows.CreateFile(source, windows.DELETE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	return windows.SetFileInformationByHandle(handle, windows.FileRenameInfoEx, &buffer[0], uint32(len(buffer)))
}

// SyncDirectory is a no-op on Windows. AtomicReplace uses modern Windows
// handle-based rename (or legacy MOVEFILE_WRITE_THROUGH fallback). The
// caller must sync source data; Windows offers no portable directory fsync here.
func SyncDirectory(string) error { return nil }
