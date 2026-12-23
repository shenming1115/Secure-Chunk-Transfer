//go:build windows

package storageutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestAtomicReplaceLockedDestinationPreservesBothFiles(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "new")
	destination := filepath.Join(dir, "state.json")
	writeFile(t, source, "new state")
	writeFile(t, destination, "previous complete state")
	// Go's os.Open shares reads and writes, but not deletion/rename, on Windows.
	lock, err := os.Open(destination)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := AtomicReplace(source, destination); err == nil {
		t.Fatal("replacement of a destination opened without delete sharing succeeded")
	}
	assertContents(t, destination, "previous complete state")
	assertContents(t, source, "new state")
}

func TestAtomicReplaceRetriesUntilLegacyReaderCloses(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "new")
	destination := filepath.Join(dir, "state.json")
	writeFile(t, source, "new state")
	writeFile(t, destination, "previous complete state")
	lock, err := os.Open(destination)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	closed := make(chan error, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		closed <- lock.Close()
	}()
	started := time.Now()
	err = AtomicReplace(source, destination)
	elapsed := time.Since(started)
	if closeErr := <-closed; closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatalf("temporary legacy reader prevented publication after closing: %v", err)
	}
	if elapsed < 75*time.Millisecond || elapsed >= time.Second {
		t.Fatalf("unexpected bounded-retry duration: %v", elapsed)
	}
	assertContents(t, destination, "new state")
	if _, err := os.Stat(source); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replacement source remains: %v", err)
	}
}

func TestAtomicReplacePreservesReadOnlyDestination(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "new")
	destination := filepath.Join(dir, "state.json")
	writeFile(t, source, "new state")
	writeFile(t, destination, "previous complete state")
	path, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		t.Fatal(err)
	}
	attrs, err := windows.GetFileAttributes(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetFileAttributes(path, attrs|windows.FILE_ATTRIBUTE_READONLY); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := windows.SetFileAttributes(path, attrs); err != nil {
			t.Errorf("restore test-only file attributes: %v", err)
		}
	})
	if err := AtomicReplace(source, destination); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("readonly permission failure was swallowed: %v", err)
	}
	if got, err := windows.GetFileAttributes(path); err != nil || got != attrs|windows.FILE_ATTRIBUTE_READONLY {
		t.Fatalf("replacement changed readonly file attributes: %#x, %v", got, err)
	}
	assertContents(t, destination, "previous complete state")
	assertContents(t, source, "new state")
}

func TestAtomicReplaceUnsupportedModernRenameUsesLegacyFallback(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "new")
	destination := filepath.Join(dir, "state.json")
	writeFile(t, source, "new state")
	writeFile(t, destination, "previous complete state")
	lock, err := os.Open(destination)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	closed := make(chan error, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		closed <- lock.Close()
	}()
	modernCalls := 0
	err = atomicReplaceWindows(source, destination, func(*uint16, []byte) error {
		modernCalls++
		// Model an older Windows version or filesystem. All replacement and
		// sharing behavior after this support check uses the real OS calls.
		return windows.ERROR_NOT_SUPPORTED
	})
	if closeErr := <-closed; closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil || modernCalls != 1 {
		t.Fatalf("legacy fallback failed or repeatedly probed unsupported flags: calls=%d err=%v", modernCalls, err)
	}
	assertContents(t, destination, "new state")
	if _, err := os.Stat(source); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replacement source remains: %v", err)
	}
}

func TestAtomicReplacePermanentACLDenialPreservesFilesAndPermissions(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "new")
	destination := filepath.Join(dir, "state.json")
	writeFile(t, source, "new state")
	writeFile(t, destination, "previous complete state")
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// Deny deletion of this destination and its parent's delete-child fallback.
	// Only this test's private temporary directory is changed; cleanup restores
	// each original DACL. Read, write and WRITE_DAC remain available.
	const fileDeleteChild = 0x40
	dirDACL := denyTestDeleteAccess(t, dir, user.User.Sid, fileDeleteChild)
	fileDACL := denyTestDeleteAccess(t, destination, user.User.Sid, windows.DELETE)
	started := time.Now()
	err = AtomicReplace(source, destination)
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("permanent ACL denial was swallowed: %v", err)
	}
	if elapsed := time.Since(started); elapsed >= time.Second {
		t.Fatalf("permanent ACL failure exceeded the bounded retry window: %v", elapsed)
	}
	assertContents(t, destination, "previous complete state")
	assertContents(t, source, "new state")
	for path, expected := range map[string]string{dir: dirDACL, destination: fileDACL} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil || sd.String() != expected {
			t.Fatalf("replacement changed test ACL for %s: %v", path, err)
		}
	}
}

func denyTestDeleteAccess(t *testing.T, path string, sid *windows.SID, mask windows.ACCESS_MASK) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	oldACL, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	newACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: mask,
		AccessMode:        windows.DENY_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}, oldACL)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, newACL, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		flags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
		if control&windows.SE_DACL_PROTECTED != 0 {
			flags |= windows.PROTECTED_DACL_SECURITY_INFORMATION
		} else {
			flags |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
		}
		if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, flags, nil, nil, oldACL, nil); err != nil {
			t.Errorf("restore test-only DACL: %v", err)
		}
	})
	changed, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return changed.String()
}
