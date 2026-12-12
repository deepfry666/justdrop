package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/deepfry666/justdrop/installer/setup/internal/installer"
)

var errUsage = errors.New("usage: pack-installer -stage <dir> -out <JustDrop-Setup.exe> [-repo <root>] [-version <ver>] [-arch amd64] [-icon <png>]")

func main() {
	if err := run(); err != nil {
		if errors.Is(err, errUsage) {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Fprintf(os.Stderr, "pack-installer: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		stageDir = flag.String("stage", "", "directory containing staged Windows release files (e.g. dist/stage)")
		repoRoot = flag.String("repo", "", "optional repository root to supplement ShellExt/regproxy/license files")
		outPath  = flag.String("out", "", "output single-file installer executable path")
		version  = flag.String("version", "", "application version (defaults to Cargo.toml workspace version)")
		arch     = flag.String("arch", "amd64", "target Windows architecture (amd64 or arm64)")
		iconPath = flag.String("icon", "", "PNG icon path for the installer executable (defaults to cmd/justdrop-setup/logo.png)")
	)
	flag.Parse()

	if *stageDir == "" || *outPath == "" {
		return errUsage
	}

	absOut, err := filepath.Abs(*outPath)
	if err != nil {
		return fmt.Errorf("resolve output path: %w", err)
	}
	absStage, err := filepath.Abs(*stageDir)
	if err != nil {
		return fmt.Errorf("resolve stage path: %w", err)
	}
	absRepo := ""
	if strings.TrimSpace(*repoRoot) != "" {
		absRepo, err = filepath.Abs(*repoRoot)
		if err != nil {
			return fmt.Errorf("resolve repo path: %w", err)
		}
	}

	ver := strings.TrimSpace(*version)
	if ver == "" && absRepo != "" {
		ver = readCargoVersion(filepath.Join(absRepo, "Cargo.toml"))
	}
	if ver == "" {
		ver = readCargoVersion(filepath.Join("..", "..", "Cargo.toml"))
	}
	if ver == "" {
		ver = "0.1.0-alpha.1"
	}

	iconFile := strings.TrimSpace(*iconPath)
	if iconFile == "" {
		iconFile = filepath.Join("cmd", "justdrop-setup", "logo.png")
	}
	var iconPNG []byte
	if data, err := os.ReadFile(iconFile); err == nil {
		iconPNG = data
	}

	sysoBytes, err := installer.BuildWinResSyso(installer.WinResOptions{
		Arch:             *arch,
		Version:          ver,
		Identifier:       installer.AppID + ".setup",
		ProductName:      installer.AppName,
		FileDescription:  installer.AppName + " 安装程序",
		CompanyName:      installer.Publisher,
		OriginalFilename: filepath.Base(absOut),
		IconPNG:          iconPNG,
		RequireAdmin:     true,
	})
	if err != nil {
		return fmt.Errorf("build Windows resource: %w", err)
	}

	sysoPath := filepath.Join("cmd", "justdrop-setup", fmt.Sprintf("zz_winres_windows_%s.syso", *arch))
	if err := os.WriteFile(sysoPath, sysoBytes, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", sysoPath, err)
	}
	defer os.Remove(sysoPath)

	tmpDir, err := os.MkdirTemp("", "justdrop-pack-installer-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	stubPath := filepath.Join(tmpDir, "justdrop-setup-stub.exe")
	ldflags := fmt.Sprintf("-s -w -H=windowsgui -X main.buildVersion=%s -X github.com/egoist/mygo.production=1", ver)
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", stubPath, "./cmd/justdrop-setup")
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH="+*arch)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("compile cmd/justdrop-setup: %w", err)
	}

	payload, meta, err := installer.PackStagePayload(absStage, absRepo, installer.Metadata{
		Name:       installer.AppName,
		Identifier: installer.AppID,
		Version:    ver,
		Arch:       *arch,
		ExeName:    installer.ExeName,
		Publisher:  installer.Publisher,
	})
	if err != nil {
		return fmt.Errorf("pack payload: %w", err)
	}

	if err := installer.AppendBundle(stubPath, absOut, payload, meta); err != nil {
		return fmt.Errorf("write installer bundle: %w", err)
	}

	var outMB float64
	if st, err := os.Stat(absOut); err == nil {
		outMB = float64(st.Size()) / (1024 * 1024)
	}
	fmt.Printf("已生成 JustDrop 现代中文安装包: %s (%.1f MB, 包含 %d 个文件, 原始 %.1f MB)\n",
		absOut, outMB, meta.FileCount, float64(meta.InstalledSize)/(1024*1024))
	return nil
}

var cargoVerRe = regexp.MustCompile(`(?m)^\s*version\s*=\s*"([^"]+)"`)

func readCargoVersion(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	m := cargoVerRe.FindSubmatch(data)
	if len(m) < 2 {
		return ""
	}
	return string(m[1])
}
