// Package appinfo reads display metadata of executables: the friendly name
// from the version resource and the icon. Read-only, local files only.
package appinfo

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Info is the display metadata of one executable.
type Info struct {
	Path    string `json:"path"`
	Title   string `json:"title,omitempty"`   // FileDescription, else ProductName
	Product string `json:"product,omitempty"` // ProductName
	Company string `json:"company,omitempty"` // CompanyName
}

var (
	mu        sync.Mutex
	infoCache = map[string]Info{}
	iconCache = map[string][]byte{} // nil value: no icon
)

// ErrBadPath is returned for paths that are not local executables.
var ErrBadPath = errors.New("yerel bir .exe/.dll yolu değil")

func checkPath(p string) (string, error) {
	if p == "" || strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") || !filepath.IsAbs(p) {
		return "", ErrBadPath // no UNC paths: avoids network access / credential leaks
	}
	ext := strings.ToLower(filepath.Ext(p))
	if ext != ".exe" && ext != ".dll" {
		return "", ErrBadPath
	}
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return "", ErrBadPath
	}
	return strings.ToLower(filepath.Clean(p)), nil
}

// Lookup returns the version-resource names of the executable at path.
func Lookup(path string) (Info, error) {
	key, err := checkPath(path)
	if err != nil {
		return Info{Path: path}, err
	}
	mu.Lock()
	if i, ok := infoCache[key]; ok {
		mu.Unlock()
		return i, nil
	}
	mu.Unlock()
	i := Info{Path: path}
	if v, err := versionStrings(path); err == nil {
		i.Product, i.Company = v["ProductName"], v["CompanyName"]
		i.Title = v["FileDescription"]
		if i.Title == "" {
			i.Title = i.Product
		}
	}
	mu.Lock()
	infoCache[key] = i
	mu.Unlock()
	return i, nil
}

func versionStrings(path string) (map[string]string, error) {
	var h windows.Handle
	n, err := windows.GetFileVersionInfoSize(path, &h)
	if err != nil || n == 0 {
		return nil, fmt.Errorf("sürüm bilgisi yok: %w", err)
	}
	buf := make([]byte, n)
	if err := windows.GetFileVersionInfo(path, 0, n, unsafe.Pointer(&buf[0])); err != nil {
		return nil, err
	}
	type langCP struct{ Lang, CP uint16 }
	var tp unsafe.Pointer
	var tl uint32
	var langs []langCP
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&tp), &tl) == nil && tl >= 4 {
		langs = unsafe.Slice((*langCP)(tp), tl/4)
	}
	langs = append(langs, langCP{0x0409, 0x04B0}, langCP{0x0409, 0x04E4}, langCP{0, 0x04B0})
	out := map[string]string{}
	for _, k := range []string{"FileDescription", "ProductName", "CompanyName"} {
		for _, l := range langs {
			var vp unsafe.Pointer
			var vl uint32
			q := fmt.Sprintf(`\StringFileInfo\%04x%04x\%s`, l.Lang, l.CP, k)
			if windows.VerQueryValue(unsafe.Pointer(&buf[0]), q, unsafe.Pointer(&vp), &vl) == nil && vl > 0 {
				s := strings.TrimSpace(windows.UTF16PtrToString((*uint16)(vp)))
				if s != "" {
					out[k] = s
					break
				}
			}
		}
	}
	return out, nil
}

var (
	shell32           = windows.NewLazySystemDLL("shell32.dll")
	user32            = windows.NewLazySystemDLL("user32.dll")
	gdi32             = windows.NewLazySystemDLL("gdi32.dll")
	pExtractIconExW   = shell32.NewProc("ExtractIconExW")
	pGetIconInfo      = user32.NewProc("GetIconInfo")
	pDestroyIcon      = user32.NewProc("DestroyIcon")
	pCreateCompatDC   = gdi32.NewProc("CreateCompatibleDC")
	pDeleteDC         = gdi32.NewProc("DeleteDC")
	pGetDIBits        = gdi32.NewProc("GetDIBits")
	pDeleteObject     = gdi32.NewProc("DeleteObject")
	pGetObjectW       = gdi32.NewProc("GetObjectW")
)

type iconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  windows.Handle
	HbmColor windows.Handle
}

type bitmap struct {
	Type       int32
	Width      int32
	Height     int32
	WidthBytes int32
	Planes     uint16
	BitsPixel  uint16
	Bits       uintptr
}

type bitmapInfoHeader struct {
	Size          uint32
	Width         int32
	Height        int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPelsPerMeter int32
	YPelsPerMeter int32
	ClrUsed       uint32
	ClrImportant  uint32
}

// Icon returns the first icon of the executable as a 32x32 PNG.
// It returns (nil, nil) when the file has no icon.
func Icon(path string) ([]byte, error) {
	key, err := checkPath(path)
	if err != nil {
		return nil, err
	}
	mu.Lock()
	if b, ok := iconCache[key]; ok {
		mu.Unlock()
		return b, nil
	}
	mu.Unlock()
	b, err := extractIcon(path)
	if err != nil {
		return nil, err
	}
	mu.Lock()
	if len(iconCache) > 2000 {
		iconCache = map[string][]byte{}
	}
	iconCache[key] = b
	mu.Unlock()
	return b, nil
}

func extractIcon(path string) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var large windows.Handle
	n, _, _ := pExtractIconExW.Call(uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&large)), 0, 1)
	if n == 0 || large == 0 {
		return nil, nil
	}
	defer pDestroyIcon.Call(uintptr(large))
	var ii iconInfo
	if r, _, e := pGetIconInfo.Call(uintptr(large), uintptr(unsafe.Pointer(&ii))); r == 0 {
		return nil, fmt.Errorf("GetIconInfo: %v", e)
	}
	if ii.HbmMask != 0 {
		defer pDeleteObject.Call(uintptr(ii.HbmMask))
	}
	if ii.HbmColor == 0 {
		return nil, nil // monochrome icon: skip
	}
	defer pDeleteObject.Call(uintptr(ii.HbmColor))
	var bm bitmap
	pGetObjectW.Call(uintptr(ii.HbmColor), unsafe.Sizeof(bm), uintptr(unsafe.Pointer(&bm)))
	w, h := int(bm.Width), int(bm.Height)
	if w <= 0 || h <= 0 || w > 256 || h > 256 {
		return nil, fmt.Errorf("beklenmeyen simge boyutu %dx%d", w, h)
	}
	dc, _, _ := pCreateCompatDC.Call(0)
	if dc == 0 {
		return nil, errors.New("CreateCompatibleDC başarısız")
	}
	defer pDeleteDC.Call(dc)
	read := func(hbm windows.Handle) ([]byte, bool) {
		bi := bitmapInfoHeader{Size: uint32(unsafe.Sizeof(bitmapInfoHeader{})), Width: int32(w), Height: -int32(h), Planes: 1, BitCount: 32}
		px := make([]byte, w*h*4)
		r, _, _ := pGetDIBits.Call(dc, uintptr(hbm), 0, uintptr(h), uintptr(unsafe.Pointer(&px[0])), uintptr(unsafe.Pointer(&bi)), 0)
		return px, r != 0
	}
	col, ok := read(ii.HbmColor)
	if !ok {
		return nil, errors.New("GetDIBits başarısız")
	}
	hasAlpha := false
	for i := 3; i < len(col); i += 4 {
		if col[i] != 0 {
			hasAlpha = true
			break
		}
	}
	var mask []byte
	if !hasAlpha && ii.HbmMask != 0 {
		mask, _ = read(ii.HbmMask)
	}
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := (y*w + x) * 4
			a := col[i+3]
			if !hasAlpha {
				a = 255
				if mask != nil && mask[i] != 0 { // white mask pixel = transparent
					a = 0
				}
			}
			img.SetNRGBA(x, y, color.NRGBA{R: col[i+2], G: col[i+1], B: col[i], A: a})
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
