package results

import (
	"errors"
	"io/fs"
	"os"
	"slices"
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
// already exists keeps its permissions.
//
// Run elevated, it refuses an existing file that may be another user's trap
// (see open.go).
func openForAppend(path string) (*os.File, error) {
	file, err := createPrivate(path)
	if !errors.Is(err, fs.ErrExist) {
		return file, err
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	}
	owners, err := trustedOwners()
	if err != nil {
		return nil, err
	}
	return openGuarded(path, owners)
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

// trustedOwners are the accounts whose results file an elevated run adds to:
// the user running it, Administrators and SYSTEM, the ones that can read a
// new one (privateDescriptor).
func trustedOwners() ([]*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	owners := []*windows.SID{user.User.Sid}
	for _, kind := range []windows.WELL_KNOWN_SID_TYPE{windows.WinBuiltinAdministratorsSid, windows.WinLocalSystemSid} {
		sid, err := windows.CreateWellKnownSid(kind)
		if err != nil {
			return nil, err
		}
		owners = append(owners, sid)
	}
	return owners, nil
}

// openGuarded opens an existing results file for an elevated run: the name
// must not be a link, and the file must belong to one of owners and have no
// other name. What is checked is the file that was opened, so it cannot be
// changed in between.
func openGuarded(path string, owners []*windows.SID) (*os.File, error) {
	file, err := openExisting(path, windows.FILE_APPEND_DATA|windows.SYNCHRONIZE|
		windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, 0)
	if err != nil {
		if info, lstatErr := os.Lstat(path); lstatErr == nil && info.Mode()&fs.ModeSymlink != 0 {
			return nil, errLink // one that leads nowhere
		}
		return nil, err
	}
	if err := checkOpened(file, path, owners); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// openExisting opens a file that must exist, with the access and the flags
// given.
func openExisting(path string, access, flags uint32) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	handle, err := windows.CreateFile(name, access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}

// nameSurrogate is the bit of a reparse point's tag that says it stands for
// another name, as a symbolic link does. Other reparse points (a file
// Windows has deduplicated, or keeps in the cloud) are the file itself.
const nameSurrogate = 0x20000000

// checkOpened says why the file opened by path must not be added to, or nil.
func checkOpened(file *os.File, path string, owners []*windows.SID) error {
	handle := windows.Handle(file.Fd())
	if kind, err := windows.GetFileType(handle); err != nil || kind != windows.FILE_TYPE_DISK {
		return err // NUL, for one: a device, which nobody can plant
	}

	// The name itself, not what it leads to: it must be the same file.
	named, err := openExisting(path, windows.FILE_READ_ATTRIBUTES, windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if err != nil {
		return err
	}
	defer named.Close()
	var tag struct{ attributes, reparseTag uint32 } // FILE_ATTRIBUTE_TAG_INFO
	if err := windows.GetFileInformationByHandleEx(windows.Handle(named.Fd()), windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&tag)), uint32(unsafe.Sizeof(tag))); err != nil {
		// Not every file system answers; one that does not has no links.
		tag.attributes = 0
	}
	if tag.attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && tag.reparseTag&nameSurrogate != 0 {
		return errLink
	}
	var opened, atName windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &opened); err != nil {
		return err
	}
	if err := windows.GetFileInformationByHandle(windows.Handle(named.Fd()), &atName); err != nil {
		return err
	}
	if opened.VolumeSerialNumber != atName.VolumeSerialNumber ||
		opened.FileIndexHigh != atName.FileIndexHigh || opened.FileIndexLow != atName.FileIndexLow {
		return errLink
	}
	if opened.NumberOfLinks > 1 {
		return errSecondName
	}

	// A file system with no permissions (FAT, on many USB sticks) has no
	// owners to check, and anyone can read what is on it.
	var features uint32
	if err := windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, &features, nil, 0); err != nil {
		return err
	}
	if features&windows.FILE_PERSISTENT_ACLS == 0 {
		return nil
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	if owner == nil || !slices.ContainsFunc(owners, owner.Equals) {
		return errOwner
	}
	return nil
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
