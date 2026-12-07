package installer

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	xdraw "golang.org/x/image/draw"
)

// WinResOptions configures the Windows PE resource COFF object (.syso)
// embedded into the installer executable.
type WinResOptions struct {
	Arch             string
	Version          string
	Identifier       string
	ProductName      string
	FileDescription  string
	CompanyName      string
	OriginalFilename string
	IconPNG          []byte
	// RequireAdmin embeds a requireAdministrator UAC manifest (required for
	// JustDropService registration, ProgramData ACL hardening, and firewall rules).
	// When false, asInvoker is emitted.
	RequireAdmin bool
}

var winIconSizes = []int{16, 24, 32, 48, 64, 128, 256}

// BuildWinResSyso encodes a Windows resource COFF object (.syso) containing
// the app icon, DPI-aware + UAC manifest, and Simplified Chinese VS_VERSION_INFO.
func BuildWinResSyso(opts WinResOptions) ([]byte, error) {
	arch, ok := map[string]struct{ machine, relocation uint16 }{
		"amd64": {0x8664, 0x0003}, // IMAGE_REL_AMD64_ADDR32NB
		"arm64": {0xAA64, 0x0002}, // IMAGE_REL_ARM64_ADDR32NB
		"386":   {0x014C, 0x0007}, // IMAGE_REL_I386_DIR32NB
	}[opts.Arch]
	if !ok {
		return nil, fmt.Errorf("unsupported Windows arch %q", opts.Arch)
	}
	if opts.Identifier == "" {
		opts.Identifier = AppID + ".setup"
	}
	if opts.ProductName == "" {
		opts.ProductName = AppName
	}
	if opts.FileDescription == "" {
		opts.FileDescription = AppName + " 安装程序"
	}
	if opts.CompanyName == "" {
		opts.CompanyName = Publisher
	}
	if opts.Version == "" {
		opts.Version = "0.1.0"
	}

	const (
		rtIcon      = 3
		rtGroupIcon = 14
		rtVersion   = 16
		rtManifest  = 24
		langNeutral = 0x0000
		langZhCN    = 0x0804
	)

	res := map[uint16]map[uint16][]byte{
		rtVersion:  {1: buildVersionInfo(opts, langZhCN)},
		rtManifest: {1: []byte(buildManifest(opts))},
	}

	if len(opts.IconPNG) > 0 {
		imgs, err := renderIconEntries(opts.IconPNG)
		if err != nil {
			return nil, fmt.Errorf("render installer icon: %w", err)
		}
		res[rtIcon] = map[uint16][]byte{}
		var group bytes.Buffer
		_ = binary.Write(&group, binary.LittleEndian, [3]uint16{0, 1, uint16(len(imgs))})
		for i, img := range imgs {
			id := uint16(i + 1)
			res[rtIcon][id] = img
			dim := byte(winIconSizes[i])
			if winIconSizes[i] >= 256 {
				dim = 0
			}
			group.Write([]byte{dim, dim, 0, 0})
			_ = binary.Write(&group, binary.LittleEndian, [2]uint16{1, 32})
			_ = binary.Write(&group, binary.LittleEndian, uint32(len(img)))
			_ = binary.Write(&group, binary.LittleEndian, id)
		}
		res[rtGroupIcon] = map[uint16][]byte{1: group.Bytes()}
	}

	types := sortedU16Keys(res)
	dirSize := func(n int) int { return 16 + 8*n }
	size := dirSize(len(types))
	count := 0
	for _, t := range types {
		size += dirSize(len(res[t])) + len(res[t])*dirSize(1)
		count += len(res[t])
	}
	entriesAt := size
	dataAt := entriesAt + 16*count

	raw := make([]byte, dataAt)
	le := binary.LittleEndian
	dir := func(at, n int) { le.PutUint16(raw[at+14:], uint16(n)) }
	var relocs []uint32
	var data bytes.Buffer
	dir(0, len(types))
	next := dirSize(len(types))
	entry := entriesAt
	for i, t := range types {
		le.PutUint32(raw[16+8*i:], uint32(t))
		le.PutUint32(raw[16+8*i+4:], uint32(next)|0x80000000)
		ids := sortedU16Keys(res[t])
		idDir := next
		dir(idDir, len(ids))
		next += dirSize(len(ids))
		for j, id := range ids {
			le.PutUint32(raw[idDir+16+8*j:], uint32(id))
			le.PutUint32(raw[idDir+16+8*j+4:], uint32(next)|0x80000000)
			dir(next, 1)
			resLang := uint32(langNeutral)
			if t == rtVersion {
				resLang = langZhCN
			}
			le.PutUint32(raw[next+16:], resLang)
			le.PutUint32(raw[next+20:], uint32(entry))
			next += dirSize(1)

			for data.Len()%8 != 0 {
				data.WriteByte(0)
			}
			le.PutUint32(raw[entry:], uint32(dataAt+data.Len()))
			le.PutUint32(raw[entry+4:], uint32(len(res[t][id])))
			relocs = append(relocs, uint32(entry))
			entry += 16
			data.Write(res[t][id])
		}
	}
	raw = append(raw, data.Bytes()...)
	for len(raw)%4 != 0 {
		raw = append(raw, 0)
	}

	var out bytes.Buffer
	const headerSize, sectionHeaderSize = 20, 40
	rawAt := headerSize + sectionHeaderSize
	relocAt := rawAt + len(raw)
	symbolsAt := relocAt + 10*len(relocs)
	_ = binary.Write(&out, le, struct {
		Machine, Sections                   uint16
		Time, Symbols, SymbolCount          uint32
		OptionalHeaderSize, Characteristics uint16
	}{arch.machine, 1, 0, uint32(symbolsAt), 1, 0, 0})
	_ = binary.Write(&out, le, struct {
		Name                                        [8]byte
		VirtualSize, VirtualAddress, RawSize, RawAt uint32
		RelocAt, LineNumbersAt                      uint32
		Relocs, LineNumbers                         uint16
		Characteristics                             uint32
	}{[8]byte{'.', 'r', 's', 'r', 'c'}, 0, 0, uint32(len(raw)), uint32(rawAt), uint32(relocAt), 0, uint16(len(relocs)), 0, 0x40000040})
	out.Write(raw)
	for _, r := range relocs {
		_ = binary.Write(&out, le, r)
		_ = binary.Write(&out, le, uint32(0))
		_ = binary.Write(&out, le, arch.relocation)
	}
	out.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	_ = binary.Write(&out, le, uint32(0))
	_ = binary.Write(&out, le, uint16(1))
	_ = binary.Write(&out, le, uint16(0))
	out.Write([]byte{3, 0})
	_ = binary.Write(&out, le, uint32(4))
	return out.Bytes(), nil
}

// BuildWinICO encodes a multi-resolution Windows .ico file from a PNG image.
// Sizes smaller than 256px are written as 32-bit BGRA DIBs for maximum Windows
// Shell compatibility; 256px is written as PNG.
func BuildWinICO(srcBytes []byte) ([]byte, error) {
	entries, err := renderIconEntries(srcBytes)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, [3]uint16{0, 1, uint16(len(entries))})
	offset := uint32(6 + 16*len(entries))
	for i, data := range entries {
		sz := winIconSizes[i]
		dim := byte(sz)
		if sz >= 256 {
			dim = 0
		}
		out.Write([]byte{dim, dim, 0, 0})
		_ = binary.Write(&out, binary.LittleEndian, [2]uint16{1, 32})
		_ = binary.Write(&out, binary.LittleEndian, [2]uint32{uint32(len(data)), offset})
		offset += uint32(len(data))
	}
	for _, data := range entries {
		out.Write(data)
	}
	return out.Bytes(), nil
}

func renderIconEntries(srcBytes []byte) ([][]byte, error) {
	src, err := png.Decode(bytes.NewReader(srcBytes))
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, len(winIconSizes))
	for _, sz := range winIconSizes {
		dst := image.NewRGBA(image.Rect(0, 0, sz, sz))
		xdraw.CatmullRom.Scale(dst, dst.Bounds(), src, src.Bounds(), xdraw.Over, nil)
		if sz >= 256 {
			var buf bytes.Buffer
			if err := png.Encode(&buf, dst); err != nil {
				return nil, err
			}
			out = append(out, buf.Bytes())
			continue
		}
		out = append(out, encodeIconDIB(dst))
	}
	return out, nil
}

func encodeIconDIB(img *image.RGBA) []byte {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	andStride := ((w + 31) / 32) * 4
	xorSize := w * h * 4
	andSize := andStride * h
	buf := make([]byte, 40+xorSize+andSize)
	le := binary.LittleEndian

	le.PutUint32(buf[0:], 40)
	le.PutUint32(buf[4:], uint32(w))
	le.PutUint32(buf[8:], uint32(h*2))
	le.PutUint16(buf[12:], 1)
	le.PutUint16(buf[14:], 32)
	le.PutUint32(buf[16:], 0)
	le.PutUint32(buf[20:], uint32(xorSize+andSize))

	xor := buf[40 : 40+xorSize]
	andMask := buf[40+xorSize:]
	for y := 0; y < h; y++ {
		srcY := b.Min.Y + (h - 1 - y)
		xorRow := y * w * 4
		andRow := y * andStride
		for x := 0; x < w; x++ {
			c := color.NRGBAModel.Convert(img.RGBAAt(b.Min.X+x, srcY)).(color.NRGBA)
			p := xorRow + x*4
			xor[p+0] = c.B
			xor[p+1] = c.G
			xor[p+2] = c.R
			xor[p+3] = c.A
			if c.A == 0 {
				andMask[andRow+(x>>3)] |= 0x80 >> uint(x&7)
			}
		}
	}
	return buf
}

func sortedU16Keys[V any](m map[uint16]V) []uint16 {
	keys := make([]uint16, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func parseWinVersion(v string) [4]uint16 {
	var out [4]uint16
	v, _, _ = strings.Cut(v, "-")
	for i, part := range strings.SplitN(v, ".", 4) {
		n, _ := strconv.Atoi(part)
		out[i] = uint16(n)
	}
	return out
}

func buildManifest(opts WinResOptions) string {
	v := parseWinVersion(opts.Version)
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return -1
	}, opts.Identifier)
	execLevel := "asInvoker"
	if opts.RequireAdmin {
		execLevel = "requireAdministrator"
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="%s" version="%d.%d.%d.%d" processorArchitecture="*"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="%s" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
    </windowsSettings>
  </application>
</assembly>
`, name, v[0], v[1], v[2], v[3], execLevel)
}

func buildVersionInfo(opts WinResOptions, langID uint16) []byte {
	v := parseWinVersion(opts.Version)
	fixed := make([]byte, 52)
	le := binary.LittleEndian
	le.PutUint32(fixed[0:], 0xFEEF04BD)
	le.PutUint32(fixed[4:], 0x00010000)
	le.PutUint32(fixed[8:], uint32(v[0])<<16|uint32(v[1]))
	le.PutUint32(fixed[12:], uint32(v[2])<<16|uint32(v[3]))
	copy(fixed[16:24], fixed[8:16])
	le.PutUint32(fixed[24:], 0x3F)
	le.PutUint32(fixed[32:], 0x00040004)
	le.PutUint32(fixed[36:], 1)

	var table []verNode
	for _, s := range [][2]string{
		{"CompanyName", opts.CompanyName},
		{"FileDescription", opts.FileDescription},
		{"FileVersion", opts.Version},
		{"InternalName", opts.OriginalFilename},
		{"OriginalFilename", opts.OriginalFilename},
		{"ProductName", opts.ProductName},
		{"ProductVersion", opts.Version},
		{"MyGoIdentifier", opts.Identifier},
	} {
		if s[1] == "" {
			continue
		}
		text := utf16.Encode([]rune(s[1] + "\x00"))
		val := make([]byte, 2*len(text))
		for i, u := range text {
			le.PutUint16(val[2*i:], u)
		}
		table = append(table, verNode{key: s[0], text: true, value: val, valueLen: len(text)})
	}
	tables := []verNode{{key: fmt.Sprintf("%04x%04x", langID, 1200), text: true, children: table}}
	translation := []byte{byte(langID), byte(langID >> 8), 0xB0, 0x04}
	root := verNode{key: "VS_VERSION_INFO", value: fixed, valueLen: len(fixed), children: []verNode{
		{key: "StringFileInfo", text: true, children: tables},
		{key: "VarFileInfo", text: true, children: []verNode{{key: "Translation", value: translation, valueLen: len(translation)}}},
	}}
	return root.encode()
}

type verNode struct {
	key      string
	text     bool
	value    []byte
	valueLen int
	children []verNode
}

func (n verNode) encode() []byte {
	b := make([]byte, 6)
	for _, u := range utf16.Encode([]rune(n.key + "\x00")) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	pad := func() {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	pad()
	b = append(b, n.value...)
	for _, child := range n.children {
		pad()
		b = append(b, child.encode()...)
	}
	binary.LittleEndian.PutUint16(b[0:], uint16(len(b)))
	binary.LittleEndian.PutUint16(b[2:], uint16(n.valueLen))
	if n.text {
		binary.LittleEndian.PutUint16(b[4:], 1)
	}
	return b
}
