package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/deepfry666/justdrop/installer/setup/internal/installer"
)

func main() {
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
		fmt.Fprintln(os.Stderr, "usage: pack-installer -stage <dir> -out <JustDrop-Setup.exe> [-repo <root>] [-version <ver>] [-arch amd64] [-icon <png>]")
		os.Exit(2)
	}

	absOut, err := filepath.Abs(*outPath)
	if err != nil {
		die("resolve output path: %v", err)
	}
	absStage, err := filepath.Abs(*stageDir)
	if err != nil {
		die("resolve stage path: %v", err)
	}
	absRepo := ""
	if strings.TrimSpace(*repoRoot) != "" {
		absRepo, err = filepath.Abs(*repoRoot)
		if err != nil {
			die("resolve repo path: %v", err)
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
		die("build Windows resource: %v", err)
	}

	sysoPath := filepath.Join("cmd", "justdrop-setup", fmt.Sprintf("zz_winres_windows_%s.syso", *arch))
	if err := os.WriteFile(sysoPath, sysoBytes, 0o644); err != nil {
		die("write %s: %v", sysoPath, err)
	}
	defer os.Remove(sysoPath)

	tmpDir, err := os.MkdirTemp("", "justdrop-pack-installer-*")
	if err != nil {
		die("create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	stubPath := filepath.Join(tmpDir, "justdrop-setup-stub.exe")
	ldflags := fmt.Sprintf("-s -w -H=windowsgui -X main.buildVersion=%s -X github.com/egoist/mygo.production=1", ver)
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", stubPath, "./cmd/justdrop-setup")
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH="+*arch)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		die("compile cmd/justdrop-setup: %v", err)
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
		die("pack payload: %v", err)
	}

	if err := installer.AppendBundle(stubPath, absOut, payload, meta); err != nil {
		die("write installer bundle: %v", err)
	}

	st, _ := os.Stat(absOut)
	fmt.Printf("已生成 JustDrop 现代中文安装包: %s (%.1f MB, 包含 %d 个文件, 原始 %.1f MB)\n",
		absOut, float64(st.Size())/(1024*1024), meta.FileCount, float64(meta.InstalledSize)/(1024*1024))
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

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "pack-installer: "+format+"\n", args...)
	os.Exit(1)
}
