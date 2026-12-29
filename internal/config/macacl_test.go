package config

import (
	"encoding/binary"
	"strings"
	"testing"
)

// macAnswer builds an answer of getattrlist as macOS gives it: the length,
// the returned attributes, an attrreference, and the kauth_filesec with
// one entry for each kind.
func macAnswer(kinds ...uint32) []byte {
	order := binary.NativeEndian
	var b []byte
	u32 := func(n uint32) { b = order.AppendUint32(b, n) }
	length := uint32(macFilesecHeader + len(kinds)*macEntrySize) //nolint:gosec // G115: a test has few entries.
	u32(macAttrHeader + length)
	u32(macReturned | macSecurityAttr)
	b = append(b, make([]byte, 16)...)
	u32(8)
	u32(length)
	u32(macFilesecMagic)
	b = append(b, make([]byte, 32)...)
	u32(uint32(len(kinds))) //nolint:gosec // G115: a test has few entries.
	u32(0)
	for _, k := range kinds {
		b = append(b, make([]byte, 16)...)
		u32(k)
		u32(1 << 1)
	}
	return b
}

func TestCheckMacACL(t *testing.T) {
	t.Parallel()
	const allow, deny, auditKind, alarm = 1, 2, 3, 4
	const inherited = 1 << 4
	set := func(b []byte, at int, n uint32) []byte {
		binary.NativeEndian.PutUint32(b[at:], n)
		return b
	}
	none := append(set(macAnswer()[:macAttrHeader], 0, macAttrHeader), make([]byte, 100)...)
	set(set(set(none, 4, macReturned), macRefOffset, 0), macRefOffset+4, 0)
	noACL := set(macAnswer(), macAttrHeader+36, macNoACL)
	const form, gives = "in a form sealtap does not know", "gives someone access"
	many := make([]uint32, macMaxEntries+1)
	for i := range many {
		many[i] = deny
	}
	tests := []struct {
		name string
		buf  []byte
		want string // "" means no error
	}{
		{"no ACL", none, ""},
		{"an empty ACL that the kernel says it returned", set(append([]byte(nil), none...), 4, macReturned|macSecurityAttr), form},
		{"no mark of the returned attributes", set(append([]byte(nil), none...), 4, 0), form},
		{"an ACL without the mark", set(macAnswer(deny), 4, macSecurityAttr), form},
		{"another attribute", set(macAnswer(deny), 4, macReturned|macSecurityAttr|1), form},
		{"an attribute of another group", set(macAnswer(deny), 12, 1), form},
		{"no ACL, with another offset", set(append([]byte(nil), none...), macRefOffset, 8), form},
		{"an ACL with another offset", set(macAnswer(deny), macRefOffset, 12), form},
		{"a filesec without an ACL", noACL, ""},
		{"an empty ACL", macAnswer(), ""},
		{"everyone deny delete", macAnswer(deny), ""},
		{"an inherited deny", macAnswer(deny | inherited), ""},
		{"the most entries", macAnswer(many[:macMaxEntries]...), ""},
		{"more bytes in the buffer", append(macAnswer(deny), make([]byte, 64)...), ""},
		{"an allow entry", macAnswer(allow), gives},
		{"an inherited allow entry", macAnswer(allow | inherited), gives},
		{"an allow entry after a deny entry", macAnswer(deny, allow), gives},
		{"an audit entry", macAnswer(auditKind), gives},
		{"an alarm entry", macAnswer(alarm), gives},
		{"kind 0", macAnswer(0), gives},
		{"an unknown kind", macAnswer(deny | 8), gives},
		{"too many entries", macAnswer(many...), form},
		{"empty", nil, form},
		{"shorter than the header", make([]byte, macAttrHeader-1), form},
		{"a length of 0", make([]byte, 100), form},
		{"an answer that is cut", macAnswer(deny)[:macAttrHeader+20], form},
		{"a length of only a part", set(macAnswer(allow), 0, macAttrHeader), form},
		{"an ACL that is not in the returned attributes", set(macAnswer(allow), 4, 0), form},
		{"another magic number", set(macAnswer(deny), macAttrHeader, 1), form},
		{"an offset into the header", set(macAnswer(deny), macRefOffset, 4), form},
		{"a negative offset", set(macAnswer(deny), macRefOffset, 0xfffffff8), form},
		{"an offset after the end", set(macAnswer(deny), macRefOffset, 4096), form},
		{"a filesec that is too short", set(macAnswer(deny), macRefOffset+4, macFilesecHeader-1), form},
		{"fewer entries than there are bytes", set(macAnswer(deny, allow), macAttrHeader+36, 1), form},
		{"no ACL, but bytes of one", set(macAnswer(allow), macAttrHeader+36, macNoACL), form},
		{"bytes after the ACL", set(append(macAnswer(deny), 0, 0, 0, 0), 0, macAttrHeader+macFilesecHeader+macEntrySize+4), form},
		{"an ACL with a length of 0", set(macAnswer(allow), macRefOffset+4, 0), form},
		{"no returned ACL, but bytes", set(set(macAnswer(allow), 4, macReturned), macRefOffset+4, 0), form},
		{"more entries than there are bytes", set(macAnswer(deny), macAttrHeader+36, 2), form},
		{"a huge count", set(macAnswer(deny), macAttrHeader+36, 0xfffffffe), form},
	}
	for _, tt := range tests {
		err := checkMacACL(tt.buf)
		if tt.want == "" && err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
		if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s: %v; want an error with %q", tt.name, err, tt.want)
		}
	}
}

// FuzzCheckMacACL: no answer makes checkMacACL panic, and an answer that
// passes never holds an entry of another kind than deny.
func FuzzCheckMacACL(f *testing.F) {
	f.Add(macAnswer(2))
	f.Add(macAnswer(1))
	f.Add(macAnswer())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, buf []byte) {
		if checkMacACL(buf) != nil || binary.NativeEndian.Uint32(buf[4:])&macSecurityAttr == 0 {
			return
		}
		// An ACL that passes: each of its entries is a deny entry.
		const first = macAttrHeader + macFilesecHeader
		for e := first; e < int(binary.NativeEndian.Uint32(buf)); e += macEntrySize {
			if kind := binary.NativeEndian.Uint32(buf[e+16:]) & 0xf; kind != 2 {
				t.Errorf("an entry of the kind %d passed", kind)
			}
		}
	})
}
