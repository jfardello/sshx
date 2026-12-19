package securefile

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// macOS ACLs can grant permissions beyond the mode bits. Permit deny-only
// ACLs (common on home directories) and reject any grants or unknown entries.
// fgetattrlist inspects the open descriptor and avoids a second path lookup.
func safeACL(fd int) bool {
	attrs := unix.Attrlist{
		Bitmapcount: unix.ATTR_BIT_MAP_COUNT,
		Commonattr:  unix.ATTR_CMN_EXTENDED_SECURITY,
	}
	var data [4096]byte
	_, _, errno := syscall.Syscall6(unix.SYS_FGETATTRLIST, uintptr(fd),
		uintptr(unsafe.Pointer(&attrs)), uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)), unix.FSOPT_REPORT_FULLSIZE, 0)
	return errno == 0 && denyOnlyACL(data[:])
}

func denyOnlyACL(data []byte) bool {
	// getattrlist(2) returns a length, then an attrreference with an offset
	// relative to the reference itself and a length for the kauth_filesec.
	const headerSize, referenceOffset = 12, 4
	if len(data) < headerSize {
		return false
	}
	order := binary.NativeEndian
	size := int(order.Uint32(data[:4]))
	if size < headerSize || size > len(data) {
		return false
	}
	length := int(order.Uint32(data[8:12]))
	if length == 0 {
		return true
	}
	start := referenceOffset + int(int32(order.Uint32(data[4:8])))
	const fileSecSize, aceSize = 44, 24
	if start < headerSize || start > size || length < fileSecSize || length > size-start {
		return false
	}
	sec := data[start : start+length]
	// See XNU's kauth.h for kauth_filesec, kauth_acl and kauth_ace.
	const fileSecMagic, noACL = 0x012cc16d, 0xffffffff
	if order.Uint32(sec[:4]) != fileSecMagic {
		return false
	}
	count := order.Uint32(sec[36:40])
	if count == noACL {
		return length == fileSecSize
	}
	if count > 128 || length != fileSecSize+int(count)*aceSize {
		return false
	}
	for i := 0; i < int(count); i++ {
		flags := fileSecSize + i*aceSize + 16
		const kindMask, deny = 0xf, 2
		if order.Uint32(sec[flags:flags+4])&kindMask != deny {
			return false
		}
	}
	return true
}
