package config

import (
	"encoding/binary"
	"errors"
)

// The access list (ACL) of a file on macOS, as getattrlist(2) returns it
// for ATTR_CMN_EXTENDED_SECURITY: a struct kauth_filesec with the entries
// of the ACL (sys/kauth.h and sys/attr.h). Only files_darwin.go reads one;
// the code is here so that its tests run on every system.
const (
	macAttrHeader = 4 + 20 + 8 // the length, the returned attributes, an attrreference
	macRefOffset  = 4 + 20     // the attrreference; its offset counts from here

	macSecurityAttr = 0x00400000 // ATTR_CMN_EXTENDED_SECURITY
	macReturned     = 0x80000000 // ATTR_CMN_RETURNED_ATTRS, in every answer

	macFilesecMagic  = 0x012cc16d // KAUTH_FILESEC_MAGIC
	macFilesecHeader = 4 + 16 + 16 + 4 + 4
	macNoACL         = 0xffffffff // KAUTH_FILESEC_NOACL
	macMaxEntries    = 128        // KAUTH_ACL_MAX_ENTRIES
	macEntrySize     = 16 + 4 + 4

	macKindMask = 0xf // KAUTH_ACE_KINDMASK
	macKindDeny = 2   // KAUTH_ACE_DENY
)

var errMacACLForm = errors.New("has an access control list (ACL) in a form sealtap does not know; see it with " +
	"ls -lde, and remove it with chmod -N")

// checkMacACL checks the answer of getattrlist: the bytes of the whole
// buffer, of which the kernel filled a part. It allows no ACL, and an ACL
// with only deny entries, such as "everyone deny delete", which macOS puts
// on a home directory. Every other entry gives someone access that the mode
// does not show. An answer that is cut, or that is not exactly as expected,
// is refused, also when it has bytes that nothing explains.
func checkMacACL(buf []byte) error {
	order := binary.NativeEndian
	if len(buf) < macAttrHeader {
		return errMacACLForm
	}
	total := uint64(order.Uint32(buf))
	if total < macAttrHeader || total > uint64(len(buf)) {
		return errMacACLForm
	}
	// Of the five groups of returned attributes, only the first has some.
	returned := order.Uint32(buf[4:])
	for i := 8; i < macRefOffset; i++ {
		if buf[i] != 0 {
			return errMacACLForm
		}
	}
	offset := uint64(order.Uint32(buf[macRefOffset:]))
	length := uint64(order.Uint32(buf[macRefOffset+4:]))
	if returned == macReturned {
		// No ACL: then the attrreference is empty, and nothing follows.
		if offset != 0 || length != 0 || total != macAttrHeader {
			return errMacACLForm
		}
		return nil
	}
	// The ACL comes right after the header.
	if returned != macReturned|macSecurityAttr || offset != macAttrHeader-macRefOffset || length < macFilesecHeader || macAttrHeader+length != total {
		return errMacACLForm
	}
	sec := buf[macAttrHeader:total]
	if order.Uint32(sec) != macFilesecMagic {
		return errMacACLForm
	}
	count := order.Uint32(sec[36:])
	if count == macNoACL {
		count = 0
	}
	if count > macMaxEntries || length != macFilesecHeader+uint64(count)*macEntrySize {
		return errMacACLForm
	}
	for i := range int(count) {
		flags := order.Uint32(sec[macFilesecHeader+i*macEntrySize+16:])
		if flags&macKindMask != macKindDeny {
			return errors.New("its access control list (ACL) gives someone access; see it with ls -lde, and " +
				"remove it with chmod -N")
		}
	}
	return nil
}
