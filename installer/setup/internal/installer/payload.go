package installer

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	AppName             = "JustDrop"
	AppID               = "dev.deepfry.justdrop"
	LegacyInnoAppID     = "{9F2B7C41-8E13-4D6A-A52C-3B8E9D0F1A74}_is1"
	ExeName             = "JustDrop.App.exe"
	ServiceExeName      = "justdrop-service.exe"
	RestoreWifiExeName  = "justdrop-restore-wifi.exe"
	RadioUsbExeName     = "justdrop-radio-usb.exe"
	RadioPcieExeName    = "justdrop-radio-pcie.exe"
	CliExeName          = "justdrop.exe"
	ShellExtDllName     = "JustDrop.ShellExt.dll"
	ServiceName         = "JustDropService"
	ServiceDisplayName  = "JustDrop AirDrop Service"
	UninstallExeName    = "Uninstall.exe"
	Publisher           = "JustDrop Contributors"
	ProjectURL          = "https://github.com/deepfry666/justdrop"
	LicenseURL          = "https://github.com/deepfry666/justdrop/blob/main/LICENSE"
	ProgramDataPrefix   = "__programdata__/"
	payloadMagic        = "JDINST01"
	footerSize          = 8 + 8 + 8 // payloadLen + metaLen + magic
)

// ErrNoPayload indicates the executable does not carry an embedded installer
// payload (for example, an installed Uninstall.exe stub or a local UI preview).
var ErrNoPayload = errors.New("未找到内嵌的安装数据包")

// Metadata describes the packaged JustDrop release embedded at the tail of the
// Windows installer executable.
type Metadata struct {
	Name          string `json:"name"`
	Identifier    string `json:"identifier"`
	Version       string `json:"version"`
	Arch          string `json:"arch"`
	ExeName       string `json:"exeName"`
	Publisher     string `json:"publisher"`
	FileCount     int    `json:"fileCount"`
	InstalledSize int64  `json:"installedSize"`
}

// packEntry maps an on-disk source file to a normalized tar archive path.
type packEntry struct {
	srcPath  string
	tarPath  string
	fileMode os.FileMode
	modTime  time.Time
	size     int64
}

// PackPayload archives every file in stageDir into a zstd-compressed tar
// stream. If stageDir follows the JustDrop release staging layout (containing
// `bin/` or `app/` subdirectories), it automatically flattens `bin/*` and
// `app/*` to the install root, maps `msix/JustDrop.ShellExt.msix` to root,
// routes `firmware/*` to `__programdata__/firmware/*`, and preserves
// `driver/`, `licenses/`, and `scripts/`.
func PackPayload(stageDir string, meta Metadata) ([]byte, Metadata, error) {
	return PackStagePayload(stageDir, "", meta)
}

// PackStagePayload archives stageDir (plus any missing ShellExt / regproxy /
// license files from repoRoot when repoRoot is non-empty) into a
// zstd-compressed tar stream.
func PackStagePayload(stageDir, repoRoot string, meta Metadata) ([]byte, Metadata, error) {
	if meta.Name == "" {
		meta.Name = AppName
	}
	if meta.Identifier == "" {
		meta.Identifier = AppID
	}
	if meta.ExeName == "" {
		meta.ExeName = ExeName
	}
	if meta.Publisher == "" {
		meta.Publisher = Publisher
	}

	entriesByTar := map[string]packEntry{}
	addFile := func(srcPath, tarRel string) error {
		tarRel = path.Clean("/" + strings.ReplaceAll(tarRel, "\\", "/"))
		tarRel = strings.TrimPrefix(tarRel, "/")
		if tarRel == "" || tarRel == "." {
			return nil
		}
		baseLower := strings.ToLower(path.Base(tarRel))
		if strings.Contains(baseLower, "-setup-") && strings.HasSuffix(baseLower, ".exe") {
			return nil
		}
		if baseLower == strings.ToLower(UninstallExeName) || baseLower == installedFileList {
			return nil
		}
		info, err := os.Stat(srcPath)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		entriesByTar[tarRel] = packEntry{
			srcPath:  srcPath,
			tarPath:  tarRel,
			fileMode: info.Mode().Perm(),
			modTime:  info.ModTime(),
			size:     info.Size(),
		}
		return nil
	}

	addDirTree := func(srcDir, tarPrefix string, flatten bool, renameFn func(relSlash string) string) error {
		info, err := os.Stat(srcDir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if !info.IsDir() {
			return nil
		}
		return filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(srcDir, p)
			if err != nil {
				return err
			}
			relSlash := filepath.ToSlash(rel)
			if flatten {
				relSlash = path.Base(relSlash)
			}
			if renameFn != nil {
				relSlash = renameFn(relSlash)
			}
			if relSlash == "" {
				return nil
			}
			tarRel := relSlash
			if tarPrefix != "" {
				tarRel = path.Join(tarPrefix, relSlash)
			}
			return addFile(p, tarRel)
		})
	}

	// Detect structured JustDrop release staging layout (dist/stage with bin/ or app/).
	if isStructuredStage(stageDir) {
		// 1. Self-contained WinUI 3 app directory -> install root
		if err := addDirTree(filepath.Join(stageDir, "app"), "", false, nil); err != nil {
			return nil, meta, err
		}
		// 2. Core Rust binaries + wintun.dll + JustDrop.ShellExt.dll -> install root
		if err := addDirTree(filepath.Join(stageDir, "bin"), "", true, func(name string) string {
			if strings.EqualFold(name, "justdrop_shell_ext.dll") {
				return ShellExtDllName
			}
			return name
		}); err != nil {
			return nil, meta, err
		}
		// 3. Optional signed Sparse MSIX -> install root
		if err := addDirTree(filepath.Join(stageDir, "msix"), "", true, nil); err != nil {
			return nil, meta, err
		}
		// 4. UMDF 2 regproxy driver package -> {app}/driver/...
		if err := addDirTree(filepath.Join(stageDir, "driver"), "driver", false, nil); err != nil {
			return nil, meta, err
		}
		// 5. Scripts -> {app}/scripts/...
		if err := addDirTree(filepath.Join(stageDir, "scripts"), "scripts", false, nil); err != nil {
			return nil, meta, err
		}
		// 6. Licenses & notices -> {app}/licenses/...
		if err := addDirTree(filepath.Join(stageDir, "licenses"), "licenses", false, nil); err != nil {
			return nil, meta, err
		}
		// 7. Firmware -> C:\ProgramData\JustDrop\firmware\...
		if err := addDirTree(filepath.Join(stageDir, "firmware"), strings.TrimSuffix(ProgramDataPrefix, "/")+"/firmware", false, nil); err != nil {
			return nil, meta, err
		}
	} else {
		// Flat stage layout (used by tests and pre-assembled stage directories).
		if err := addDirTree(stageDir, "", false, nil); err != nil {
			return nil, meta, err
		}
	}

	// Optionally supplement with repo-tracked ShellExt, regproxy, and license
	// files (mirroring installer/justdrop-setup.iss) when not already staged.
	if strings.TrimSpace(repoRoot) != "" {
		addIfMissing := func(srcRel, tarRel string) error {
			if _, exists := entriesByTar[tarRel]; exists {
				return nil
			}
			full := filepath.Join(repoRoot, filepath.FromSlash(srcRel))
			if _, err := os.Stat(full); err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				return err
			}
			return addFile(full, tarRel)
		}
		repoFiles := [][2]string{
			{"ui/JustDrop.ShellExt/AppxManifest.xml", "AppxManifest.xml"},
			{"ui/JustDrop.ShellExt/win10-fallback.reg", "scripts/win10-fallback.reg"},
			{"ui/JustDrop.ShellExt/scripts/register-sparse-package.ps1", "scripts/register-sparse-package.ps1"},
			{"ui/JustDrop.ShellExt/scripts/unregister-sparse-package.ps1", "scripts/unregister-sparse-package.ps1"},
			{"driver/regproxy/README.md", "driver/regproxy/README.md"},
			{"driver/regproxy/regproxy.inf", "driver/regproxy/regproxy.inf"},
			{"driver/regproxy/scripts/install-regproxy.ps1", "driver/regproxy/scripts/install-regproxy.ps1"},
			{"driver/regproxy/scripts/restore-oem-wifi.ps1", "driver/regproxy/scripts/restore-oem-wifi.ps1"},
			{"LICENSE", "licenses/LICENSE"},
			{"crates/justdrop-radio-proto/NOTICE.md", "licenses/justdrop-radio-proto-NOTICE.md"},
			{"crates/justdrop-radio-usb/NOTICE.md", "licenses/justdrop-radio-usb-NOTICE.md"},
			{"crates/justdrop-radio-pcie/NOTICE.md", "licenses/justdrop-radio-pcie-NOTICE.md"},
			{"crates/justdrop-identity/NOTICE.md", "licenses/justdrop-identity-NOTICE.md"},
		}
		for _, rf := range repoFiles {
			if err := addIfMissing(rf[0], rf[1]); err != nil {
				return nil, meta, err
			}
		}
		// Copy ShellExt Assets/*.png into Assets/ if missing.
		assetsDir := filepath.Join(repoRoot, "ui", "JustDrop.ShellExt", "Assets")
		if dirEntries, err := os.ReadDir(assetsDir); err == nil {
			for _, de := range dirEntries {
				if !de.IsDir() && strings.HasSuffix(strings.ToLower(de.Name()), ".png") {
					tarRel := "Assets/" + de.Name()
					if _, exists := entriesByTar[tarRel]; !exists {
						if err := addFile(filepath.Join(assetsDir, de.Name()), tarRel); err != nil {
							return nil, meta, err
						}
					}
				}
			}
		}
	}

	if len(entriesByTar) == 0 {
		return nil, meta, fmt.Errorf("stage directory %s has no files to package", stageDir)
	}

	// Sort tar paths deterministically for reproducible archives.
	keys := make([]string, 0, len(entriesByTar))
	for k := range entriesByTar {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf, zstd.WithEncoderLevel(zstd.SpeedBestCompression))
	if err != nil {
		return nil, meta, fmt.Errorf("init zstd encoder: %w", err)
	}
	tw := tar.NewWriter(zw)

	var fileCount int
	var installedSize int64
	writtenDirs := map[string]bool{}
	ensureDirHeader := func(dir string, modTime time.Time) error {
		if dir == "" || dir == "." || writtenDirs[dir] {
			return nil
		}
		parts := strings.Split(dir, "/")
		cur := ""
		for _, part := range parts {
			if cur == "" {
				cur = part
			} else {
				cur += "/" + part
			}
			if writtenDirs[cur] {
				continue
			}
			writtenDirs[cur] = true
			if err := tw.WriteHeader(&tar.Header{
				Name:     cur + "/",
				Mode:     0o755,
				Typeflag: tar.TypeDir,
				ModTime:  modTime,
			}); err != nil {
				return err
			}
		}
		return nil
	}

	for _, k := range keys {
		ent := entriesByTar[k]
		if dir := path.Dir(ent.tarPath); dir != "." {
			if err := ensureDirHeader(dir, ent.modTime); err != nil {
				_ = tw.Close()
				_ = zw.Close()
				return nil, meta, err
			}
		}
		hdr := &tar.Header{
			Name:     ent.tarPath,
			Mode:     int64(ent.fileMode),
			Size:     ent.size,
			Typeflag: tar.TypeReg,
			ModTime:  ent.modTime,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, meta, err
		}
		f, err := os.Open(ent.srcPath)
		if err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, meta, err
		}
		n, copyErr := io.Copy(tw, f)
		closeErr := f.Close()
		if copyErr != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, meta, copyErr
		}
		if closeErr != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, meta, closeErr
		}
		fileCount++
		installedSize += n
	}

	if err := tw.Close(); err != nil {
		_ = zw.Close()
		return nil, meta, err
	}
	if err := zw.Close(); err != nil {
		return nil, meta, err
	}

	meta.FileCount = fileCount
	meta.InstalledSize = installedSize
	return buf.Bytes(), meta, nil
}

func isStructuredStage(stageDir string) bool {
	for _, sub := range []string{"bin", "app"} {
		if info, err := os.Stat(filepath.Join(stageDir, sub)); err == nil && info.IsDir() {
			return true
		}
	}
	return false
}

// AppendBundle writes stubPath followed by payloadBytes, JSON metadata, and a
// fixed 24-byte trailer to outPath.
func AppendBundle(stubPath, outPath string, payloadBytes []byte, meta Metadata) error {
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}

	tmpPath := outPath + ".tmp"
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		_ = dst.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	src, err := os.Open(stubPath)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	_ = src.Close()
	if err != nil {
		return err
	}
	if _, err := dst.Write(payloadBytes); err != nil {
		return err
	}
	if _, err := dst.Write(metaBytes); err != nil {
		return err
	}
	var footer [footerSize]byte
	binary.LittleEndian.PutUint64(footer[0:8], uint64(len(payloadBytes)))
	binary.LittleEndian.PutUint64(footer[8:16], uint64(len(metaBytes)))
	copy(footer[16:24], payloadMagic)
	if _, err := dst.Write(footer[:]); err != nil {
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	cleanup = false
	return os.Rename(tmpPath, outPath)
}

// Bundle represents an opened self-extracting installer executable.
type Bundle struct {
	Path          string
	StubSize      int64
	PayloadOffset int64
	PayloadSize   int64
	Meta          Metadata
}

// OpenBundle inspects exePath for an appended installer payload. It handles
// both unsigned installers (trailer at EOF) and Authenticode-signed PE
// installers (trailer immediately preceding the PE Certificate Table).
func OpenBundle(exePath string) (*Bundle, error) {
	f, err := os.Open(exePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	fileSize := st.Size()
	if fileSize < footerSize {
		return nil, ErrNoPayload
	}

	trailerEnd, err := findBundleTrailerEnd(f, fileSize)
	if err != nil {
		return nil, err
	}

	var footer [footerSize]byte
	if _, err := f.ReadAt(footer[:], trailerEnd-footerSize); err != nil {
		return nil, err
	}
	payloadLen := int64(binary.LittleEndian.Uint64(footer[0:8]))
	metaLen := int64(binary.LittleEndian.Uint64(footer[8:16]))
	if payloadLen <= 0 || metaLen <= 0 || metaLen > 1<<20 || payloadLen+metaLen+footerSize > trailerEnd {
		return nil, fmt.Errorf("安装包尾部元数据已损坏")
	}

	metaOffset := trailerEnd - footerSize - metaLen
	payloadOffset := metaOffset - payloadLen
	metaBuf := make([]byte, metaLen)
	if _, err := f.ReadAt(metaBuf, metaOffset); err != nil {
		return nil, err
	}
	var meta Metadata
	if err := json.Unmarshal(metaBuf, &meta); err != nil {
		return nil, fmt.Errorf("解析安装包信息失败：%w", err)
	}
	return &Bundle{
		Path:          exePath,
		StubSize:      payloadOffset,
		PayloadOffset: payloadOffset,
		PayloadSize:   payloadLen,
		Meta:          meta,
	}, nil
}

// findBundleTrailerEnd locates the exclusive end offset of the 24-byte
// JDINST01 trailer. For unsigned executables it is fileSize; for Authenticode-
// signed PE executables, signtool appends 0..7 padding bytes + WIN_CERTIFICATE
// after the overlay and records the certificate file offset in PE
// DataDirectory[4] (IMAGE_DIRECTORY_ENTRY_SECURITY).
func findBundleTrailerEnd(f *os.File, fileSize int64) (int64, error) {
	var magic [8]byte
	if _, err := f.ReadAt(magic[:], fileSize-8); err == nil && string(magic[:]) == payloadMagic {
		return fileSize, nil
	}

	certOff, certSize, _, ok := readPESecurityDirectory(f, fileSize)
	if !ok || certOff < footerSize || certSize == 0 || certOff > fileSize {
		return 0, ErrNoPayload
	}
	for pad := int64(0); pad <= 16; pad++ {
		end := certOff - pad
		if end < footerSize {
			break
		}
		if _, err := f.ReadAt(magic[:], end-8); err == nil && string(magic[:]) == payloadMagic {
			return end, nil
		}
	}
	return 0, ErrNoPayload
}

// readPESecurityDirectory parses a PE/PE32+ header and returns the raw file
// offset & size of IMAGE_DIRECTORY_ENTRY_SECURITY, along with the file offset
// of the DataDirectory[4] entry itself (so CopyStubTo can clear it).
func readPESecurityDirectory(f *os.File, fileSize int64) (certOff, certSize, secDirFieldOff int64, ok bool) {
	if fileSize < 0x40 {
		return 0, 0, 0, false
	}
	var dos [0x40]byte
	if _, err := f.ReadAt(dos[:], 0); err != nil || dos[0] != 'M' || dos[1] != 'Z' {
		return 0, 0, 0, false
	}
	peOff := int64(binary.LittleEndian.Uint32(dos[0x3C:0x40]))
	if peOff < 0x40 || peOff+24+120 > fileSize {
		return 0, 0, 0, false
	}
	var peHdr [24]byte
	if _, err := f.ReadAt(peHdr[:], peOff); err != nil || string(peHdr[0:4]) != "PE\x00\x00" {
		return 0, 0, 0, false
	}
	optSize := int64(binary.LittleEndian.Uint16(peHdr[20:22]))
	optOff := peOff + 24
	if optSize < 120 || optOff+optSize > fileSize {
		return 0, 0, 0, false
	}
	var optMagic [2]byte
	if _, err := f.ReadAt(optMagic[:], optOff); err != nil {
		return 0, 0, 0, false
	}
	var ddOff int64
	var numDirsOff int64
	switch binary.LittleEndian.Uint16(optMagic[:]) {
	case 0x10B: // PE32
		numDirsOff = optOff + 92
		ddOff = optOff + 96
	case 0x20B: // PE32+
		numDirsOff = optOff + 108
		ddOff = optOff + 112
	default:
		return 0, 0, 0, false
	}
	secFieldOff := ddOff + 4*8
	if secFieldOff+8 > optOff+optSize {
		return 0, 0, 0, false
	}
	var numDirsBuf [4]byte
	if _, err := f.ReadAt(numDirsBuf[:], numDirsOff); err != nil || binary.LittleEndian.Uint32(numDirsBuf[:]) <= 4 {
		return 0, 0, 0, false
	}
	var secDir [8]byte
	if _, err := f.ReadAt(secDir[:], secFieldOff); err != nil {
		return 0, 0, 0, false
	}
	cOff := int64(binary.LittleEndian.Uint32(secDir[0:4]))
	cSz := int64(binary.LittleEndian.Uint32(secDir[4:8]))
	return cOff, cSz, secFieldOff, true
}

// clearPESecurityDirectory zeroes DataDirectory[4] (Certificate Table) and the
// PE CheckSum in a stripped Uninstall.exe stub when the source installer was
// Authenticode-signed, preventing dangling offsets past EOF.
func clearPESecurityDirectory(path string) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return
	}
	certOff, certSize, secFieldOff, ok := readPESecurityDirectory(f, st.Size())
	if !ok || (certOff == 0 && certSize == 0) {
		return
	}
	var zeros [8]byte
	_, _ = f.WriteAt(zeros[:], secFieldOff)
	// Also clear OptionalHeader.CheckSum (at optOff+64) so it stays valid.
	var dos [0x40]byte
	if _, err := f.ReadAt(dos[:], 0); err == nil {
		peOff := int64(binary.LittleEndian.Uint32(dos[0x3C:0x40]))
		_, _ = f.WriteAt(zeros[:4], peOff+24+64)
	}
}

// renameWithRetry retries os.Rename briefly on transient Windows file-lock
// errors (e.g. antivirus/Defender scanning a freshly written executable).
func renameWithRetry(oldpath, newpath string) error {
	var err error
	for attempt := range 20 {
		err = os.Rename(oldpath, newpath)
		if err == nil || !isTransientRenameErr(err) {
			return err
		}
		time.Sleep(time.Duration(attempt+1) * 10 * time.Millisecond)
	}
	return err
}

// CopyStubTo writes only the executable stub (excluding the compressed app
// payload) to destPath via a sibling temp file + atomic rename, producing a
// clean Uninstall.exe without truncating an existing copy on failure.
func (b *Bundle) CopyStubTo(destPath string) error {
	src, err := os.Open(b.Path)
	if err != nil {
		return err
	}
	defer src.Close()

	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	dst, err := os.CreateTemp(dir, ".uninstall-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := dst.Name()
	_, err = io.CopyN(dst, src, b.StubSize)
	if closeErr := dst.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	clearPESecurityDirectory(tmpPath)
	_ = os.Chmod(tmpPath, 0o755)
	if err := renameWithRetry(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// extractTo unpacks app files into a same-volume staging directory first and
// commits them atomically into appRoot with backup & rollback. Entries prefixed
// with `__programdata__/` are safely extracted into programDataRoot (when
// non-nil). recordBatch is called once before swapping files so ownership is
// persisted atomically without per-file fsync overhead.
func (b *Bundle) extractTo(
	appRoot *os.Root,
	programDataRoot *os.Root,
	onProgress func(doneBytes, totalBytes int64, relPath string),
	recordBatch func([]string) error,
) error {
	// Best-effort sweep of any leftover backup dirs from a previous reboot-deferred upgrade.
	if entries, err := os.ReadDir(appRoot.Name()); err == nil {
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), ".justdrop-backup-") {
				_ = os.RemoveAll(filepath.Join(appRoot.Name(), e.Name()))
			}
		}
	}

	f, err := os.Open(b.Path)
	if err != nil {
		return err
	}
	defer f.Close()

	sr := io.NewSectionReader(f, b.PayloadOffset, b.PayloadSize)
	zr, err := zstd.NewReader(sr)
	if err != nil {
		return fmt.Errorf("无法读取安装包压缩数据：%w", err)
	}
	defer zr.Close()

	stageDir, err := os.MkdirTemp(appRoot.Name(), ".justdrop-stage-*")
	if err != nil {
		return fmt.Errorf("创建安装暂存目录失败：%w", err)
	}
	defer os.RemoveAll(stageDir)

	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return fmt.Errorf("打开安装暂存目录失败：%w", err)
	}
	defer stageRoot.Close()

	type stagedEntry struct {
		cleanRel      string
		target        string
		isProgramData bool
	}
	var staged []stagedEntry

	tr := tar.NewReader(zr)
	total := b.Meta.InstalledSize
	var written int64
	buf := make([]byte, 64*1024)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("解压安装包失败：%w", err)
		}

		cleanRel := path.Clean("/" + strings.ReplaceAll(hdr.Name, "\\", "/"))
		cleanRel = strings.TrimPrefix(cleanRel, "/")
		if cleanRel == "" || cleanRel == "." {
			continue
		}

		isPD := false
		innerRel := cleanRel
		if strings.HasPrefix(cleanRel, ProgramDataPrefix) {
			isPD = true
			innerRel = strings.TrimPrefix(cleanRel, ProgramDataPrefix)
			if innerRel == "" || innerRel == "." {
				continue
			}
		}

		target, err := filepath.Localize(innerRel)
		if err != nil || (!isPD && strings.EqualFold(target, installedFileList)) {
			return fmt.Errorf("非法安装路径：%s", hdr.Name)
		}

		stageRel := target
		if isPD {
			stageRel = filepath.Join("__pd__", target)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := stageRoot.MkdirAll(stageRel, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := stageRoot.MkdirAll(filepath.Dir(stageRel), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode)
			if mode == 0 {
				mode = 0o644
			}
			out, err := stageRoot.OpenFile(stageRel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			for {
				n, rerr := tr.Read(buf)
				if n > 0 {
					if _, werr := out.Write(buf[:n]); werr != nil {
						_ = out.Close()
						return werr
					}
					written += int64(n)
					if onProgress != nil {
						onProgress(written, total, innerRel)
					}
				}
				if errors.Is(rerr, io.EOF) {
					break
				}
				if rerr != nil {
					_ = out.Close()
					return rerr
				}
			}
			if err := out.Close(); err != nil {
				return err
			}
			staged = append(staged, stagedEntry{
				cleanRel:      innerRel,
				target:        target,
				isProgramData: isPD,
			})
		}
	}

	// Commit staged app files into appRoot with backup & rollback so an
	// interrupted or blocked upgrade never leaves a broken installation behind.
	backupDir, err := os.MkdirTemp(appRoot.Name(), ".justdrop-backup-*")
	if err != nil {
		return fmt.Errorf("创建升级备份目录失败：%w", err)
	}
	keepBackup := false
	defer func() {
		if !keepBackup {
			cleanupTempDirWithRebootFallback(backupDir, appRoot.Name())
		}
	}()

	// Persist the complete staged app file list once before swapping files so
	// crash recovery tracks every replaced file without per-file fsync storms.
	if recordBatch != nil {
		appRelPaths := make([]string, 0, len(staged))
		for _, ent := range staged {
			if !ent.isProgramData {
				appRelPaths = append(appRelPaths, ent.cleanRel)
			}
		}
		if err := recordBatch(appRelPaths); err != nil {
			return err
		}
	}

	type swappedEntry struct {
		target     string
		hadOld     bool
		backupPath string
	}
	swapped := make([]swappedEntry, 0, len(staged))
	rollback := func() {
		for i := len(swapped) - 1; i >= 0; i-- {
			sw := swapped[i]
			dstAbs := filepath.Join(appRoot.Name(), sw.target)
			_ = os.Remove(dstAbs)
			if sw.hadOld {
				if rerr := renameWithRetry(sw.backupPath, dstAbs); rerr != nil {
					keepBackup = true
				}
			}
		}
	}

	for i, ent := range staged {
		if ent.isProgramData {
			continue
		}
		if err := appRoot.MkdirAll(filepath.Dir(ent.target), 0o755); err != nil {
			rollback()
			return err
		}
		dstAbs := filepath.Join(appRoot.Name(), ent.target)
		srcAbs := filepath.Join(stageDir, ent.target)
		var sw swappedEntry
		sw.target = ent.target
		if _, statErr := appRoot.Lstat(ent.target); statErr == nil {
			sw.backupPath = filepath.Join(backupDir, fmt.Sprintf("%d.bak", i))
			if err := renameWithRetry(dstAbs, sw.backupPath); err != nil {
				rollback()
				return fmt.Errorf("备份旧文件 %s 失败：%w", ent.cleanRel, err)
			}
			sw.hadOld = true
		} else if !errors.Is(statErr, fs.ErrNotExist) {
			rollback()
			return statErr
		}
		if err := renameWithRetry(srcAbs, dstAbs); err != nil {
			if sw.hadOld {
				if rerr := renameWithRetry(sw.backupPath, dstAbs); rerr != nil {
					keepBackup = true
				}
			}
			rollback()
			return fmt.Errorf("替换文件 %s 失败：%w", ent.cleanRel, err)
		}
		swapped = append(swapped, sw)
	}

	// Copy staged ProgramData files (e.g. firmware) into programDataRoot.
	// Using os.Root guarantees path traversal or symlink escapes are rejected.
	if programDataRoot != nil {
		for _, ent := range staged {
			if !ent.isProgramData {
				continue
			}
			if err := programDataRoot.MkdirAll(filepath.Dir(ent.target), 0o755); err != nil {
				rollback()
				return fmt.Errorf("创建固件目录失败：%w", err)
			}
			srcFile, err := os.Open(filepath.Join(stageDir, "__pd__", ent.target))
			if err != nil {
				rollback()
				return err
			}
			dstFile, err := programDataRoot.OpenFile(ent.target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				_ = srcFile.Close()
				rollback()
				return fmt.Errorf("写入固件文件 %s 失败：%w", ent.cleanRel, err)
			}
			_, copyErr := io.Copy(dstFile, srcFile)
			closeDst := dstFile.Close()
			_ = srcFile.Close()
			if copyErr != nil {
				rollback()
				return fmt.Errorf("写入固件文件 %s 失败：%w", ent.cleanRel, copyErr)
			}
			if closeDst != nil {
				rollback()
				return fmt.Errorf("保存固件文件 %s 失败：%w", ent.cleanRel, closeDst)
			}
		}
	}

	return nil
}
