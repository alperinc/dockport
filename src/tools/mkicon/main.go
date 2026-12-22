// Command mkicon renders Dockport's icon (same design as ui/web/icon.svg) to
// PNG files used for the Windows executable resources.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

func main() {
	out := os.Args[1]
	sizes := []int{16, 24, 32, 48, 64, 128, 256}
	var pngs [][]byte
	for _, s := range sizes {
		var buf bytes.Buffer
		if err := png.Encode(&buf, render(s)); err != nil {
			panic(err)
		}
		pngs = append(pngs, buf.Bytes())
		must(os.WriteFile(filepath.Join(out, fmt.Sprintf("icon%d.png", s)), buf.Bytes(), 0o644))
	}
	// ICO container with PNG-compressed images (supported since Windows Vista).
	var ico bytes.Buffer
	binary.Write(&ico, binary.LittleEndian, []uint16{0, 1, uint16(len(sizes))})
	off := 6 + 16*len(sizes)
	for i, s := range sizes {
		dim := uint8(s)
		if s == 256 {
			dim = 0
		}
		ico.Write([]byte{dim, dim, 0, 0})
		binary.Write(&ico, binary.LittleEndian, []uint16{1, 32})
		binary.Write(&ico, binary.LittleEndian, []uint32{uint32(len(pngs[i])), uint32(off)})
		off += len(pngs[i])
	}
	for _, p := range pngs {
		ico.Write(p)
	}
	must(os.WriteFile(filepath.Join(out, "dockport.ico"), ico.Bytes(), 0o644))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// render draws the 64x64 design scaled to size s with 4x supersampling.
func render(s int) *image.NRGBA {
	const ss = 4
	img := image.NewNRGBA(image.Rect(0, 0, s, s))
	bg := [3]float64{0x0f, 0x76, 0x6e}
	fg := [3]float64{0xec, 0xfe, 0xff}
	wave := [3]float64{0x5e, 0xea, 0xd4}
	type seg struct{ x1, y1, x2, y2 float64 }
	bars := []seg{{14, 40, 50, 40}, {18, 40, 18, 28}, {18, 28, 26, 28}, {26, 28, 26, 40}, {30, 40, 30, 22}, {30, 22, 38, 22}, {38, 22, 38, 40}, {42, 40, 42, 32}, {42, 32, 48, 32}, {48, 32, 48, 40}}
	for py := 0; py < s; py++ {
		for px := 0; px < s; px++ {
			var r, g, b, a float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/ss) * 64 / float64(s)
					y := (float64(py) + (float64(sy)+0.5)/ss) * 64 / float64(s)
					if !inRoundRect(x, y, 64, 14) {
						continue
					}
					c := bg
					for _, l := range bars {
						if distSeg(x, y, l.x1, l.y1, l.x2, l.y2) <= 2 {
							c = fg
						}
					}
					// wave: y = 46 + 4*sin(...) approximation of the svg curve
					wy := 46 + 3*math.Sin((x-12)/40*2*math.Pi)
					if x >= 11 && x <= 53 && math.Abs(y-wy) <= 2 {
						c = wave
					}
					r, g, b, a = r+c[0], g+c[1], b+c[2], a+1
				}
			}
			n := float64(ss * ss)
			if a > 0 {
				img.SetNRGBA(px, py, color.NRGBA{uint8(r / a), uint8(g / a), uint8(b / a), uint8(255 * a / n)})
			}
		}
	}
	return img
}

func inRoundRect(x, y, w, rad float64) bool {
	cx := math.Max(rad, math.Min(w-rad, x))
	cy := math.Max(rad, math.Min(w-rad, y))
	return (x-cx)*(x-cx)+(y-cy)*(y-cy) <= rad*rad
}

func distSeg(px, py, x1, y1, x2, y2 float64) float64 {
	dx, dy := x2-x1, y2-y1
	t := ((px-x1)*dx + (py-y1)*dy) / (dx*dx + dy*dy)
	t = math.Max(0, math.Min(1, t))
	ex, ey := x1+t*dx-px, y1+t*dy-py
	return math.Sqrt(ex*ex + ey*ey)
}
