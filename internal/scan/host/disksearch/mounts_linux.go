package disksearch

import (
	"os"
	"strings"
)

// defaultStarts is where the walk starts when no folders are given: the
// whole file tree. Other local disks (a separate /opt, /home or /var) are
// mounted inside it and are walked too.
func defaultStarts() []string { return []string{"/"} }

// skippedTypes are the file system types left out, with the reason.
var skippedTypes = map[string]string{
	// Not real files: the kernel's views of itself.
	"proc": "not real files", "sysfs": "not real files", "devtmpfs": "not real files", "devpts": "not real files",
	"cgroup": "not real files", "cgroup2": "not real files", "securityfs": "not real files", "debugfs": "not real files",
	"tracefs": "not real files", "pstore": "not real files", "bpf": "not real files", "mqueue": "not real files",
	"hugetlbfs": "not real files", "configfs": "not real files", "fusectl": "not real files", "binfmt_misc": "not real files",
	"nsfs": "not real files", "efivarfs": "not real files", "selinuxfs": "not real files", "rpc_pipefs": "not real files",
	"autofs": "mounted on demand",
	// In memory, emptied at every start.
	"tmpfs": "in memory", "ramfs": "in memory",
	// Another machine's files.
	"nfs": "network file system", "nfs4": "network file system", "cifs": "network file system", "smb3": "network file system",
	"smbfs": "network file system", "ncpfs": "network file system", "9p": "network or virtual machine share",
	"afs": "network file system", "ceph": "network file system", "glusterfs": "network file system",
	"fuse.glusterfs": "network file system", "fuse.sshfs": "network file system", "lustre": "network file system",
	"gpfs": "network file system", "fuse.rclone": "network file system", "fuse.s3fs": "network file system",
	"beegfs": "network file system", "fuse.beegfs": "network file system", "davfs": "network file system",
	"fuse.davfs2": "network file system", "fuse.ceph": "network file system", "fuse.ceph-fuse": "network file system",
	"fuse.curlftpfs": "network file system", "fuse.smbnetfs": "network file system", "fuse.gvfsd-fuse": "network file system",
	"fuse.gcsfuse": "network file system", "fuse.goofys": "network file system", "fuse.blobfuse": "network file system",
	"fuse.juicefs": "network file system", "fuse.moosefs": "network file system", "fuse.seaweedfs": "network file system",
	"ocfs2": "shared cluster file system", "gfs2": "shared cluster file system",
	// The files of the machine that runs this virtual machine.
	"virtiofs": "virtual machine share", "vboxsf": "virtual machine share", "vmhgfs": "virtual machine share",
	"fuse.vmhgfs-fuse": "virtual machine share", "drvfs": "virtual machine share",
	// A running container's view of its image (Docker, Podman, containerd,
	// CRI-O). The image's layers are ordinary folders on the disk (under
	// /var/lib/docker, /var/lib/containers or /var/lib/containerd) and are
	// searched there; walking the view as well would report every file
	// twice. fuse-overlayfs is the same for rootless Podman.
	"overlay": "a container's view of image layers searched elsewhere", "fuse.fuse-overlayfs": "a container's view of image layers searched elsewhere",
}

// alwaysSkipped are left out whatever the mount table says.
var alwaysSkipped = map[string]string{"/proc": "not real files", "/sys": "not real files", "/dev": "not real files"}

// skipFolders lists the mount points to leave out, from the kernel's
// mount table (only for this machine, root "/").
func skipFolders(root string) map[string]string {
	skips := map[string]string{}
	for folder, reason := range alwaysSkipped {
		skips[folder] = reason
	}
	if root != "" && root != "/" {
		return skips
	}
	if data, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		skipMounts(skips, string(data))
	}
	return skips
}

// skipMounts adds the folders of a mount table that are to be left out.
func skipMounts(skips map[string]string, table string) {
	for folder, fsType := range parseMountInfo(table) {
		if reason, skip := skippedTypes[fsType]; skip {
			skips[folder] = reason + ", " + fsType
		}
	}
}

// mountEscapes undoes the escapes of the mount table.
var mountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// parseMountInfo reads /proc/self/mountinfo: one mount per line, the
// fifth field is where it is mounted, and the file system type is the
// first field after " - ". For example:
//
//	36 25 0:32 / /proc rw,nosuid shared:13 - proc proc rw
//
// Spaces, tabs, line breaks and backslashes in folder names are written as
// \040, \011, \012 and \134.
func parseMountInfo(text string) map[string]string {
	mounts := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		before, after, found := strings.Cut(line, " - ")
		fields, tail := strings.Fields(before), strings.Fields(after)
		if !found || len(fields) < 5 || len(tail) < 1 {
			continue
		}
		folder := mountEscapes.Replace(fields[4])
		mounts[folder] = tail[0]
	}
	return mounts
}
