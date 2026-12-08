package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	_ "image/jpeg"
	"image/png"
	"log"
	"math"
	"os"
	"path/filepath"

	"github.com/tc-hib/winres"
	"golang.org/x/image/draw"
)

func main() {
	if len(os.Args) < 3 {
		log.Fatalf("usage: genicons <source.jpg> <repo-root>")
	}
	srcPath := os.Args[1]
	repoRoot := os.Args[2]

	f, err := os.Open(srcPath)
	if err != nil {
		log.Fatalf("open src: %v", err)
	}
	defer f.Close()

	srcImg, _, err := image.Decode(f)
	if err != nil {
		log.Fatalf("decode src: %v", err)
	}

	assetsDir := filepath.Join(repoRoot, "assets")
	_ = os.MkdirAll(assetsDir, 0o755)

	// 1. Full logo 512x512 (for splash / installer header)
	full512 := resize(srcImg, srcImg.Bounds(), 512, 512)
	savePNG(filepath.Join(assetsDir, "logo-full.png"), full512)

	// 2. Extract ONLY the globe + shield + orbit mark (strictly above the "Neeo VPN" text)
	// by scanning the tight non-white bounding box in the upper 70% of the image, then centering
	// it on a clean white square canvas with balanced padding so nothing is ever clipped.
	markSquare := extractCenteredMark(srcImg)

	mark256 := applyRoundedMask(resize(markSquare, markSquare.Bounds(), 256, 256), 54)
	savePNG(filepath.Join(assetsDir, "logo-mark.png"), mark256)

	// Also copy logo-mark.png into core/pkg/runner and installer/windows for //go:embed
	_ = os.MkdirAll(filepath.Join(repoRoot, "installer/windows/uninstaller"), 0o755)
	savePNG(filepath.Join(repoRoot, "core/pkg/runner/logo_mark.png"), mark256)
	savePNG(filepath.Join(repoRoot, "installer/windows/assets/logo_mark.png"), mark256)
	savePNG(filepath.Join(repoRoot, "installer/windows/assets/logo_full.png"), full512)
	savePNG(filepath.Join(repoRoot, "installer/windows/uninstaller/logo_mark.png"), mark256)

	// 3. Multi-size Windows ICO (16, 20, 24, 32, 48, 64, 128, 256)
	sizes := []int{16, 20, 24, 32, 48, 64, 128, 256}
	var iconImages []image.Image
	for _, sz := range sizes {
		r := int(math.Round(float64(sz) * 0.21))
		iconImages = append(iconImages, applyRoundedMask(resize(markSquare, markSquare.Bounds(), sz, sz), r))
	}
	icoBytes := buildICO(iconImages)
	if err := os.WriteFile(filepath.Join(assetsDir, "icon.ico"), icoBytes, 0o644); err != nil {
		log.Fatalf("write icon.ico: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "installer/windows/assets/icon.ico"), icoBytes, 0o644); err != nil {
		log.Fatalf("write installer icon.ico: %v", err)
	}

	// 3b. Tray status icons with clear green (connected) and red (disconnected) rounded frames
	traySizes := []int{16, 20, 24, 32, 48, 64}
	greenBorder := color.RGBA{R: 22, G: 163, B: 74, A: 255} // #16a34a emerald/green
	redBorder := color.RGBA{R: 220, G: 38, B: 38, A: 255}   // #dc2626 red

	trayConnectedICO := buildICO(buildBorderedIcons(markSquare, traySizes, greenBorder))
	trayDisconnectedICO := buildICO(buildBorderedIcons(markSquare, traySizes, redBorder))
	if err := os.WriteFile(filepath.Join(assetsDir, "tray-connected.ico"), trayConnectedICO, 0o644); err != nil {
		log.Fatalf("write tray-connected.ico: %v", err)
	}
	if err := os.WriteFile(filepath.Join(assetsDir, "tray-disconnected.ico"), trayDisconnectedICO, 0o644); err != nil {
		log.Fatalf("write tray-disconnected.ico: %v", err)
	}

	// 4. Generate Windows .syso resource objects:
	//    - neeo-vpn.exe gets ID 1 (default app icon), ID 2 (green tray icon), ID 3 (red tray icon)
	//    - neeo-vpn-setup.exe gets ID 1 (default app icon)
	iconObj, err := winres.LoadICO(bytes.NewReader(icoBytes))
	if err != nil {
		log.Fatalf("winres LoadICO: %v", err)
	}
	trayOnObj, err := winres.LoadICO(bytes.NewReader(trayConnectedICO))
	if err != nil {
		log.Fatalf("winres LoadICO tray-connected: %v", err)
	}
	trayOffObj, err := winres.LoadICO(bytes.NewReader(trayDisconnectedICO))
	if err != nil {
		log.Fatalf("winres LoadICO tray-disconnected: %v", err)
	}

	writeSysoIcons(
		filepath.Join(repoRoot, "core/cmd/neeo-service/rsrc_windows_amd64.syso"),
		map[winres.ID]*winres.Icon{
			winres.ID(1): iconObj,
			winres.ID(2): trayOnObj,
			winres.ID(3): trayOffObj,
		},
		winres.AsInvoker,
		"Neeo VPN",
	)
	writeSysoIcons(
		filepath.Join(repoRoot, "installer/windows/rsrc_windows_amd64.syso"),
		map[winres.ID]*winres.Icon{
			winres.ID(1): iconObj,
		},
		winres.RequireAdministrator,
		"Neeo VPN Setup",
	)
	writeSysoIcons(
		filepath.Join(repoRoot, "installer/windows/uninstaller/rsrc_windows_amd64.syso"),
		map[winres.ID]*winres.Icon{
			winres.ID(1): iconObj,
		},
		winres.RequireAdministrator,
		"Neeo VPN Uninstaller",
	)

	log.Println("Generated logo-full.png, logo-mark.png, icon.ico, tray status icons, and Windows .syso resources successfully!")
}

func writeSysoIcons(dstPath string, icons map[winres.ID]*winres.Icon, execLevel winres.ExecutionLevel, desc string) {
	rs := &winres.ResourceSet{}
	for id, icon := range icons {
		if err := rs.SetIcon(id, icon); err != nil {
			log.Fatalf("SetIcon %v: %v", id, err)
		}
	}
	rs.SetManifest(winres.AppManifest{
		Description:         desc,
		Compatibility:       winres.Win10AndAbove,
		ExecutionLevel:      execLevel,
		DPIAwareness:        winres.DPIPerMonitorV2,
		UseCommonControlsV6: true,
	})
	out, err := os.Create(dstPath)
	if err != nil {
		log.Fatalf("create %s: %v", dstPath, err)
	}
	defer out.Close()
	if err := rs.WriteObject(out, winres.ArchAMD64); err != nil {
		log.Fatalf("WriteObject %s: %v", dstPath, err)
	}
}

func buildBorderedIcons(markSquare *image.RGBA, sizes []int, borderCol color.RGBA) []image.Image {
	var imgs []image.Image
	for _, sz := range sizes {
		imgs = append(imgs, renderBorderedIcon(markSquare, sz, borderCol))
	}
	return imgs
}

// renderBorderedIcon draws a crisp antialiased rounded-square colored frame around the centered logo mark
// so VPN connected (green) vs disconnected (red) state is unmistakable even at 16x16 in the Windows tray.
func renderBorderedIcon(markSquare *image.RGBA, sz int, borderCol color.RGBA) *image.NRGBA {
	border := math.Max(2.0, math.Round(float64(sz)*0.135))
	outerR := math.Max(3.0, math.Round(float64(sz)*0.22))
	innerR := math.Max(1.0, outerR-border)

	// Inset the logo inside the inner white box so the frame never covers the shield.
	inset := int(math.Floor(border))
	innerSize := sz - 2*inset
	if innerSize < 4 {
		innerSize = 4
	}
	scaledMark := resize(markSquare, markSquare.Bounds(), innerSize, innerSize)

	// Compose white background + inset logo into an RGBA buffer.
	composed := image.NewRGBA(image.Rect(0, 0, sz, sz))
	for i := 0; i < len(composed.Pix); i += 4 {
		composed.Pix[i] = 255
		composed.Pix[i+1] = 255
		composed.Pix[i+2] = 255
		composed.Pix[i+3] = 255
	}
	draw.Copy(composed, image.Pt(inset, inset), scaledMark, scaledMark.Bounds(), draw.Over, nil)

	out := image.NewNRGBA(image.Rect(0, 0, sz, sz))
	wf := float64(sz - 1)
	hf := float64(sz - 1)

	sdfRoundedRect := func(x, y, x0, y0, x1, y1, r float64) float64 {
		cx := (x0 + x1) * 0.5
		cy := (y0 + y1) * 0.5
		hx := (x1 - x0) * 0.5 - r
		hy := (y1 - y0) * 0.5 - r
		if hx < 0 {
			hx = 0
		}
		if hy < 0 {
			hy = 0
		}
		qx := math.Abs(x-cx) - hx
		qy := math.Abs(y-cy) - hy
		return math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) + math.Min(math.Max(qx, qy), 0) - r
	}

	for y := 0; y < sz; y++ {
		for x := 0; x < sz; x++ {
			fx, fy := float64(x), float64(y)
			dOuter := sdfRoundedRect(fx, fy, 0, 0, wf, hf, outerR)
			if dOuter >= 0.5 {
				out.SetNRGBA(x, y, color.NRGBA{0, 0, 0, 0})
				continue
			}
			outerAlpha := 1.0
			if dOuter > -0.5 {
				outerAlpha = 0.5 - dOuter
			}

			dInner := sdfRoundedRect(fx, fy, border, border, wf-border, hf-border, innerR)
			bg := composed.RGBAAt(x, y)

			// Smoothly blend between inner logo pixel (dInner <= -0.5) and border color (dInner >= 0.5)
			t := 0.0
			if dInner >= 0.5 {
				t = 1.0
			} else if dInner > -0.5 {
				t = dInner + 0.5
			}
			r := uint8(math.Round(float64(bg.R)*(1-t) + float64(borderCol.R)*t))
			g := uint8(math.Round(float64(bg.G)*(1-t) + float64(borderCol.G)*t))
			b := uint8(math.Round(float64(bg.B)*(1-t) + float64(borderCol.B)*t))
			a := uint8(math.Round(outerAlpha * 255))
			out.SetNRGBA(x, y, color.NRGBA{R: r, G: g, B: b, A: a})
		}
	}
	return out
}

func extractCenteredMark(src image.Image) *image.RGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	// Limit vertical scan to the upper 70% of the source logo so the "Neeo VPN" wordmark
	// at the bottom is strictly excluded.
	yLimit := b.Min.Y + int(float64(h)*0.70)

	minX, minY := b.Max.X, yLimit
	maxX, maxY := b.Min.X, b.Min.Y

	for y := b.Min.Y; y < yLimit; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r, g, bl, _ := src.At(x, y).RGBA()
			// Non-white pixel threshold (< 244 on 8-bit scale => < 62700 in 16-bit)
			if r < 62700 || g < 62700 || bl < 62700 {
				if x < minX {
					minX = x
				}
				if x > maxX {
					maxX = x
				}
				if y < minY {
					minY = y
				}
				if y > maxY {
					maxY = y
				}
			}
		}
	}

	// Fallback if scan found nothing
	if minX >= maxX || minY >= maxY {
		minX = b.Min.X + int(float64(w)*0.15)
		maxX = b.Min.X + int(float64(w)*0.85)
		minY = b.Min.Y + int(float64(h)*0.07)
		maxY = b.Min.Y + int(float64(h)*0.69)
	}

	markW := maxX - minX + 1
	markH := maxY - minY + 1
	side := markW
	if markH > side {
		side = markH
	}
	// Add ~10% clean white padding around every edge so the rounded icon corners never clip the globe/orbit.
	canvasSide := int(math.Round(float64(side) * 1.20))
	canvas := image.NewRGBA(image.Rect(0, 0, canvasSide, canvasSide))
	// Fill with pure white matching the source background
	for i := 0; i < len(canvas.Pix); i += 4 {
		canvas.Pix[i] = 255
		canvas.Pix[i+1] = 255
		canvas.Pix[i+2] = 255
		canvas.Pix[i+3] = 255
	}

	offX := (canvasSide - markW) / 2
	offY := (canvasSide - markH) / 2
	dstRect := image.Rect(offX, offY, offX+markW, offY+markH)
	draw.Copy(canvas, dstRect.Min, src, image.Rect(minX, minY, maxX+1, maxY+1), draw.Over, nil)
	return canvas
}

func resize(src image.Image, srcRect image.Rectangle, dstW, dstH int) *image.RGBA {
	dst := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	draw.CatmullRom.Scale(dst, dst.Bounds(), src, srcRect, draw.Over, nil)
	return dst
}

func applyRoundedMask(img *image.RGBA, radius int) *image.NRGBA {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	out := image.NewNRGBA(b)
	r := float64(radius)

	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := img.RGBAAt(x, y)
			dx := 0.0
			dy := 0.0
			if float64(x) < r {
				dx = r - float64(x)
			} else if float64(x) > float64(w-1)-r {
				dx = float64(x) - (float64(w-1) - r)
			}
			if float64(y) < r {
				dy = r - float64(y)
			} else if float64(y) > float64(h-1)-r {
				dy = float64(y) - (float64(h-1) - r)
			}
			dist := math.Hypot(dx, dy)
			if dist > r+0.5 {
				out.SetNRGBA(x, y, color.NRGBA{0, 0, 0, 0})
			} else if dist > r-0.5 {
				alpha := uint8(math.Round((r + 0.5 - dist) * 255))
				out.SetNRGBA(x, y, color.NRGBA{c.R, c.G, c.B, alpha})
			} else {
				out.SetNRGBA(x, y, color.NRGBA{c.R, c.G, c.B, 255})
			}
		}
	}
	return out
}

func savePNG(path string, img image.Image) {
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		log.Fatalf("encode png %s: %v", path, err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		log.Fatalf("write png %s: %v", path, err)
	}
}

func buildICO(imgs []image.Image) []byte {
	var pngBlobs [][]byte
	for _, im := range imgs {
		var b bytes.Buffer
		if err := png.Encode(&b, im); err != nil {
			log.Fatalf("ico png encode: %v", err)
		}
		pngBlobs = append(pngBlobs, b.Bytes())
	}

	var out bytes.Buffer
	// ICONDIR header (6 bytes)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0)) // reserved
	_ = binary.Write(&out, binary.LittleEndian, uint16(1)) // type = 1 (icon)
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(imgs)))

	offset := uint32(6 + 16*len(imgs))
	for i, im := range imgs {
		w := im.Bounds().Dx()
		h := im.Bounds().Dy()
		wb := byte(w)
		hb := byte(h)
		if w >= 256 {
			wb = 0
		}
		if h >= 256 {
			hb = 0
		}
		out.WriteByte(wb)
		out.WriteByte(hb)
		out.WriteByte(0) // color count
		out.WriteByte(0) // reserved
		_ = binary.Write(&out, binary.LittleEndian, uint16(1))  // planes
		_ = binary.Write(&out, binary.LittleEndian, uint16(32)) // bit count
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(pngBlobs[i])))
		_ = binary.Write(&out, binary.LittleEndian, offset)
		offset += uint32(len(pngBlobs[i]))
	}
	for _, blob := range pngBlobs {
		out.Write(blob)
	}
	return out.Bytes()
}
