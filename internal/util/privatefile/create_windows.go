package privatefile

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Create makes a new file at path, open for adding to, that only the user
// running Clavesight, Administrators and Windows itself (SYSTEM) can read (see
// descriptor). It fails if anything is there already, a link included, with an
// error that errors.Is reports as fs.ErrExist.
func Create(path string) (*os.File, error) {
	descriptor, err := descriptor()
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
	// FILE_FLAG_OPEN_REPARSE_POINT: a link that leads nowhere counts as a
	// file that exists, instead of its target being created.
	handle, err := windows.CreateFile(name, windows.FILE_APPEND_DATA|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, attributes,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}

// descriptor gives full access to the user running the program, to
// Administrators and to Windows itself (SYSTEM), and to nobody else: the
// "P" stops the folder's own permissions being added. The user is named, not
// left to ownership, so that a file made by an administrator's scan can
// still be read without raising rights.
func descriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return windows.SecurityDescriptorFromString(
		"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user.User.Sid.String() + ")")
}
