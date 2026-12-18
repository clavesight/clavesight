package results

import (
	"errors"
	"io/fs"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// openForAppend opens the results file for adding to, creating it if it is
// missing. The file lists every server scanned, its weaknesses and the
// software on each machine, which is what an attacker would look for.
//
// Windows ignores the permission bits Go passes, so a new file would take its
// folder's permissions, which often let other users read it. It is created
// here with a list of its own instead (see privateDescriptor). A file that
// already exists is left as it is.
func openForAppend(path string) (*os.File, error) {
	file, err := createPrivate(path)
	if errors.Is(err, fs.ErrExist) {
		return os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	}
	return file, err
}

// createPrivate creates a file that must not exist yet, with its permissions
// set from the start, so that there is no moment when others can open it.
func createPrivate(path string) (*os.File, error) {
	descriptor, err := privateDescriptor()
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	attributes := &windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attributes.Length = uint32(unsafe.Sizeof(*attributes))
	// FILE_APPEND_DATA without FILE_WRITE_DATA: every write goes to the end.
	handle, err := windows.CreateFile(name, windows.FILE_APPEND_DATA|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, attributes,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}

// privateDescriptor gives full access to the user running the program, to
// Administrators and to Windows itself (SYSTEM), and to nobody else: the
// "P" stops the folder's own permissions being added. The user is named, not
// left to ownership, so that a file made by an administrator's scan can
// still be read without raising rights.
func privateDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return windows.SecurityDescriptorFromString(
		"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user.User.Sid.String() + ")")
}
