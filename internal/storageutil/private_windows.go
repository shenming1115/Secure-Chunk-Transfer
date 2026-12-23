//go:build windows

package storageutil

import (
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"unsafe"
)

func privateDirectoryDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + u.User.Sid.String() + ")(A;OICI;FA;;;SY)")
}
func createPrivateDirectory(path string) error {
	sd, err := privateDirectoryDescriptor()
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := windows.CreateDirectory(name, &sa); err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return nil
}
func validatePrivateDirectory(path string, info os.FileInfo) error {
	if isReparseFile(info) {
		return errors.New("private directory cannot be a reparse point")
	}
	want, err := privateDirectoryDescriptor()
	if err != nil {
		return err
	}
	got, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if got.String() != want.String() {
		return errors.New("history root requires a protected private Windows ACL")
	}
	return nil
}
