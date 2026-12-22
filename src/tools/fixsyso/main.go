// Command fixsyso makes a COFF resource object produced by MSVC cvtres.exe
// linkable by Go's internal linker: absolute metadata symbols such as
// @comp.id (section number -1) are re-tagged as debug symbols (-2), which Go
// skips. Symbol indices, relocations and resource data are left unchanged.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
)

func main() {
	path := os.Args[1]
	b, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	if len(b) < 20 || binary.LittleEndian.Uint16(b) != 0x8664 {
		panic("not an x64 COFF object")
	}
	symOff := int(binary.LittleEndian.Uint32(b[8:]))
	nsyms := int(binary.LittleEndian.Uint32(b[12:]))
	changed := 0
	for i := 0; i < nsyms; i++ {
		e := b[symOff+18*i : symOff+18*(i+1)]
		sect := int16(binary.LittleEndian.Uint16(e[12:]))
		naux := int(e[17])
		if sect == -1 && !bytes.Equal(e[:8], []byte("@feat.00")) {
			binary.LittleEndian.PutUint16(e[12:], uint16(0xFFFE)) // IMAGE_SYM_DEBUG
			changed++
		}
		i += naux
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("fixsyso: %s (%d sembol)\n", path, changed)
}
