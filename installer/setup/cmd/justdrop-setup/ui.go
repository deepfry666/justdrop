package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"image/png"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"github.com/deepfry666/justdrop/installer/setup/internal/installer"
)

//go:embed logo.png
var logoPNG []byte

const (
	winWidth  = 560
	winHeight = 668
)

var (
	logoOnce sync.Once
	logoBmp  *ui.Bitmap
)

func appLogo() *ui.Bitmap {
	logoOnce.Do(func() {
		if img, err := png.Decode(bytes.NewReader(logoPNG)); err == nil {
			logoBmp = ui.NewBitmap(img)
		}
	})
	return logoBmp
}

func mustSVG(s string) *ui.SVG { return ui.MustParseSVG([]byte(s)) }

var (
	iconSun         = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/></svg>`)
	iconMoon        = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20.985 12.486a9 9 0 1 1-9.473-9.472c.405-.022.617.46.402.803a6 6 0 0 0 8.268 8.268c.344-.215.825-.004.803.401"/></svg>`)
	iconMin         = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M5 12h14"/></svg>`)
	iconClose       = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M18 6 6 18M6 6l12 12"/></svg>`)
	iconChevronDown = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>`)
	iconFolder      = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg>`)
	iconCheck       = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>`)
	iconAlert       = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`)
	iconTrash       = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>`)
	iconSparkle     = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/></svg>`)
	iconRadio       = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9"/><path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5"/><circle cx="12" cy="12" r="2"/><path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5"/><path d="M19.1 4.9C23 8.8 23 15.1 19.1 19"/></svg>`)
	iconZap         = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg>`)
	iconFiles       = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.1-3.1a2 2 0 0 0-2.8 0L6 21"/></svg>`)
	iconShieldWifi  = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`)
	iconLaptop      = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M2 20h20"/></svg>`)
	iconPhone       = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M12 18h.01"/></svg>`)
	iconInfo        = mustSVG(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>`)
)

type capabilityHighlight struct {
	id      string
	title   string
	summary string
	icon    *ui.SVG
	color   ui.Color
}

var justdropHighlights = []capabilityHighlight{
	{
		id:      "native",
		title:   "原生隔空投送",
		summary: "Windows ⇄ iPhone / iPad / Mac",
		icon:    iconRadio,
		color:   ui.Hex("#0A84FF"),
	},
	{
		id:      "direct",
		title:   "本地直连免流量",
		summary: "无需登录账号，不走云端中转",
		icon:    iconZap,
		color:   ui.Hex("#06B6D4"),
	},
	{
		id:      "anything",
		title:   "万物一键互传",
		summary: "照片、视频、文件夹与网页链接",
		icon:    iconFiles,
		color:   ui.Hex("#3B82F6"),
	},
	{
		id:      "guard",
		title:   "自动守护网络",
		summary: "用完自动恢复原厂 Wi-Fi 不掉线",
		icon:    iconShieldWifi,
		color:   ui.Hex("#10B981"),
	},
}

type setupPalette struct {
	dark          bool
	bgHex         string
	bg            ui.Color
	card          ui.Color
	cardAlt       ui.Color
	chipBg        ui.Color
	popover       ui.Color
	border        ui.Color
	cardHighlight ui.Color
	inputBg       ui.Color
	inputBorder   ui.Color
	inputFocus    ui.Color
	text          ui.Color
	strong        ui.Color
	muted         ui.Color
	faint         ui.Color
	hover         ui.Color
	press         ui.Color
	accent        ui.Color
	accentLight   ui.Color
	accentDeep    ui.Color
	accentHover   ui.Color
	accentSoft    ui.Color
	danger        ui.Color
	dangerLight   ui.Color
	dangerDeep    ui.Color
	dangerHover   ui.Color
	dangerSoft    ui.Color
	success       ui.Color
	successSoft   ui.Color
	warning       ui.Color
	warningSoft   ui.Color
	shadow        ui.Color
	accentShadow  ui.Color
	orbSecondary  ui.Color
}

var (
	white   = ui.RGB(255, 255, 255)
	darkPal = setupPalette{
		dark:          true,
		bgHex:         "#070b12",
		bg:            ui.Hex("#070b12"),
		card:          ui.RGBA(16, 23, 36, 0.90),
		cardAlt:       ui.RGBA(255, 255, 255, 0.042),
		chipBg:        ui.RGBA(255, 255, 255, 0.06),
		popover:       ui.Hex("#141b29"),
		border:        ui.RGBA(255, 255, 255, 0.095),
		cardHighlight: ui.RGBA(255, 255, 255, 0.07),
		inputBg:       ui.Hex("#0b101b"),
		inputBorder:   ui.RGBA(255, 255, 255, 0.14),
		inputFocus:    ui.RGBA(10, 132, 255, 0.78),
		text:          ui.RGBA(255, 255, 255, 0.92),
		strong:        white,
		muted:         ui.RGBA(255, 255, 255, 0.62),
		faint:         ui.RGBA(255, 255, 255, 0.42),
		hover:         ui.RGBA(255, 255, 255, 0.075),
		press:         ui.RGBA(255, 255, 255, 0.13),
		accent:        ui.Hex("#0A84FF"),
		accentLight:   ui.Hex("#38BDF8"),
		accentDeep:    ui.Hex("#0066CC"),
		accentHover:   ui.Hex("#2B98FF"),
		accentSoft:    ui.RGBA(10, 132, 255, 0.16),
		danger:        ui.Hex("#ef4444"),
		dangerLight:   ui.Hex("#f85c5c"),
		dangerDeep:    ui.Hex("#dc2626"),
		dangerHover:   ui.Hex("#f87171"),
		dangerSoft:    ui.RGBA(239, 68, 68, 0.16),
		success:       ui.Hex("#22c55e"),
		successSoft:   ui.RGBA(34, 197, 94, 0.16),
		warning:       ui.Hex("#f59e0b"),
		warningSoft:   ui.RGBA(245, 158, 11, 0.16),
		shadow:        ui.RGBA(0, 0, 0, 0.62),
		accentShadow:  ui.RGBA(10, 132, 255, 0.38),
		orbSecondary:  ui.Hex("#06B6D4"),
	}
	lightPal = setupPalette{
		dark:          false,
		bgHex:         "#f2f6fc",
		bg:            ui.Hex("#f2f6fc"),
		card:          ui.RGBA(255, 255, 255, 0.94),
		cardAlt:       ui.Hex("#f5f8fd"),
		chipBg:        ui.RGBA(255, 255, 255, 0.85),
		popover:       ui.Hex("#ffffff"),
		border:        ui.RGBA(15, 23, 42, 0.085),
		cardHighlight: ui.RGBA(255, 255, 255, 0.96),
		inputBg:       ui.Hex("#f7faff"),
		inputBorder:   ui.RGBA(15, 23, 42, 0.13),
		inputFocus:    ui.RGBA(0, 113, 227, 0.68),
		text:          ui.RGBA(15, 23, 42, 0.90),
		strong:        ui.Hex("#0b1324"),
		muted:         ui.RGBA(15, 23, 42, 0.58),
		faint:         ui.RGBA(15, 23, 42, 0.42),
		hover:         ui.RGBA(15, 23, 42, 0.055),
		press:         ui.RGBA(15, 23, 42, 0.095),
		accent:        ui.Hex("#0071E3"),
		accentLight:   ui.Hex("#1E90FF"),
		accentDeep:    ui.Hex("#0056B8"),
		accentHover:   ui.Hex("#0A84FF"),
		accentSoft:    ui.RGBA(0, 113, 227, 0.10),
		danger:        ui.Hex("#dc2626"),
		dangerLight:   ui.Hex("#ef4444"),
		dangerDeep:    ui.Hex("#b91c1c"),
		dangerHover:   ui.Hex("#ef4444"),
		dangerSoft:    ui.RGBA(220, 38, 38, 0.10),
		success:       ui.Hex("#16a34a"),
		successSoft:   ui.RGBA(22, 163, 74, 0.12),
		warning:       ui.Hex("#d97706"),
		warningSoft:   ui.RGBA(217, 119, 6, 0.12),
		shadow:        ui.RGBA(15, 23, 42, 0.10),
		accentShadow:  ui.RGBA(0, 113, 227, 0.30),
		orbSecondary:  ui.Hex("#38BDF8"),
	}
)

var (
	screenAnim = ui.Animation{Spring: ui.SpringOptions{Duration: 360 * time.Millisecond, Bounce: 0.14}}
	panelAnim  = ui.Animation{Spring: ui.SpringOptions{Duration: 300 * time.Millisecond, Bounce: 0.12}}
	microAnim  = ui.Animation{Spring: ui.SpringOptions{Duration: 220 * time.Millisecond, Bounce: 0.16}}
	colorAnim  = ui.Animation{Duration: 180 * time.Millisecond, Oklab: true}
)

func paletteFor(dark bool) setupPalette {
	if dark {
		return darkPal
	}
	return lightPal
}

func (s *setupApp) view(c *ui.Context) {
	if !s.themePicked && s.win != nil {
		s.dark = mygo.Theme.IsDark()
	}
	pal := paletteFor(s.dark)
	if s.win != nil && s.winBg != pal.bgHex {
		s.winBg = pal.bgHex
		s.win.SetBackgroundColor(pal.bgHex)
	}

	var t ui.Theme
	if pal.dark {
		t = *ui.DarkTheme()
		t.Surface = ui.Hex("#1a2234")
		t.SurfaceHover = ui.Hex("#242f46")
		t.SurfacePressed = ui.Hex("#2c3954")
	} else {
		t = *ui.LightTheme()
		t.Surface = ui.Hex("#edf2fa")
		t.SurfaceHover = ui.Hex("#e2eaf6")
		t.SurfacePressed = ui.Hex("#d5e1f2")
	}
	t.Background = pal.popover
	t.Border = pal.border
	t.Text = pal.text
	t.TextMuted = pal.muted
	t.Accent = pal.accent
	t.AccentHover = pal.accentHover
	t.AccentText = white
	t.Selection = pal.accent.Alpha(0.32)
	t.Radius = 8
	t.Spacing = 4
	t.FontSize = 13
	t.Font = appFont
	c.SetTheme(&t)
	c.SetMenuPresentation(ui.PopoverMenus)

	s.mu.Lock()
	screen := s.screen
	prog := s.progress
	errMsg := s.errMsg
	s.mu.Unlock()

	if !s.screenSeen || s.lastScreen != screen {
		s.screenSeen = true
		s.lastScreen = screen
		s.screenEnteredAt = c.Now()
	}
	enteredAt := s.screenEnteredAt

	root := ui.Box(c.Key("setup-root")).Fill().Background(pal.bg)
	bgColor := root.AnimateColor("root-bg", pal.bg, colorAnim)
	root.Background(bgColor).Draw(func(p *ui.Painter, r ui.Rect) {
		drawAuroraBackdrop(p, r, pal, screen)
	})

	root.Children(func() {
		ui.Column(c.Key("frame")).Fill().Children(func() {
			s.titleBar(c, pal, screen)
			body := ui.Column(c.Key("body")).Grow(1).Padding(4, 26, 16, 26).Justify(ui.Center)
			body.Children(func() {
				stage := ui.Column(c.Key(screenKey(screen))).Gap(10).
					Transition(ui.ElementTransition{
						Animation: &screenAnim,
						Enter:     &ui.Motion{Y: 14, Opacity: 0, Scale: 0.975},
					})
				stage.Children(func() {
					switch screen {
					case screenInstallReady:
						s.installReadyView(c, pal)
					case screenConfirmClose:
						s.confirmCloseView(c, pal)
					case screenInstalling:
						s.progressView(c, pal, "正在安装 JustDrop", prog, false)
					case screenInstallDone:
						s.installDoneView(c, pal, enteredAt)
					case screenUninstallReady:
						s.uninstallReadyView(c, pal)
					case screenUninstalling:
						s.progressView(c, pal, "正在卸载 JustDrop", prog, true)
					case screenUninstallDone:
						s.uninstallDoneView(c, pal, enteredAt)
					case screenError:
						s.errorView(c, pal, errMsg)
					}
				})
			})
		})
	})
}

func screenKey(screen setupScreen) string {
	switch screen {
	case screenInstallReady:
		return "screen-install-ready"
	case screenConfirmClose:
		return "screen-confirm-close"
	case screenInstalling:
		return "screen-installing"
	case screenInstallDone:
		return "screen-install-done"
	case screenUninstallReady:
		return "screen-uninstall-ready"
	case screenUninstalling:
		return "screen-uninstalling"
	case screenUninstallDone:
		return "screen-uninstall-done"
	default:
		return "screen-error"
	}
}

// drawAuroraBackdrop paints a living, sky-blue + cyan-blue ambient aurora
// directly on the root element so foreground controls always stay sharp.
func drawAuroraBackdrop(p *ui.Painter, r ui.Rect, pal setupPalette, screen setupScreen) {
	phase := 0.0
	if !p.Preferences().ReduceMotion {
		phase = float64(p.Now().UnixMilli()%18000) / 18000.0 * 2 * math.Pi
		p.AnimationFrameRate(30)
	}

	primary := pal.accent
	switch screen {
	case screenInstallDone, screenUninstallDone:
		primary = pal.success
	case screenConfirmClose:
		primary = pal.warning
	case screenError:
		primary = pal.danger
	}

	pAlpha, sAlpha := float32(0.13), float32(0.095)
	if pal.dark {
		pAlpha, sAlpha = 0.20, 0.14
	}

	cx1 := float32(0.45 + 0.09*math.Sin(phase))
	cy1 := float32(0.14 + 0.05*math.Cos(phase*0.8))
	rad1 := r.W * float32(0.70+0.05*math.Sin(phase*1.3))
	p.FillRadialGradient(r, ui.RadialGradient{
		Center: ui.Point{X: cx1, Y: cy1},
		Radius: rad1,
		Oklab:  true,
		Stops: []ui.GradientStop{
			{Color: primary.Alpha(pAlpha), At: 0},
			{Color: primary.Alpha(pAlpha * 0.36), At: 0.48},
			{Color: ui.Transparent, At: 1},
		},
	}, 0)

	cx2 := float32(0.84 + 0.08*math.Cos(phase*0.9+1.1))
	cy2 := float32(0.78 + 0.07*math.Sin(phase*0.7+0.6))
	rad2 := r.W * 0.64
	p.FillRadialGradient(r, ui.RadialGradient{
		Center: ui.Point{X: cx2, Y: cy2},
		Radius: rad2,
		Oklab:  true,
		Stops: []ui.GradientStop{
			{Color: pal.orbSecondary.Alpha(sAlpha), At: 0},
			{Color: pal.orbSecondary.Alpha(sAlpha * 0.30), At: 0.52},
			{Color: ui.Transparent, At: 1},
		},
	}, 0)
}

func (s *setupApp) titleBar(c *ui.Context, pal setupPalette, screen setupScreen) {
	busy := screen == screenInstalling || screen == screenUninstalling
	bar := ui.Row(c.Key("titlebar")).Height(44).Padding(0, 14, 0, 18).AlignItems(ui.Center).Gap(8)
	bar.Children(func() {
		drag := ui.Row(c.Key("drag-zone")).Grow(1).Height(44).AlignItems(ui.Center).Gap(8).DragWindow()
		drag.Children(func() {
			dotColor := pal.accent
			if screen == screenInstallDone || screen == screenUninstallDone {
				dotColor = pal.success
			} else if screen == screenError {
				dotColor = pal.danger
			}
			ui.Box(c.Key("title-dot")).Size(7, 7).Radius(999).Background(dotColor).Shrink(0)
			label := "JustDrop 安装向导"
			if s.uninstallMode {
				label = "JustDrop 卸载向导"
			}
			ui.Text(c, label).FontSize(12).FontWeight(500).TextColor(pal.muted).SingleLine()
		})

		themeIcon := iconSun
		themeTip := "切换到浅色主题"
		if !pal.dark {
			themeIcon = iconMoon
			themeTip = "切换到深色主题"
		}
		if winIconButton(c, "theme-toggle", themeIcon, pal, false, themeTip, true).Clicked() {
			s.dark = !s.dark
			s.themePicked = true
		}

		if winIconButton(c, "win-min", iconMin, pal, false, "最小化", false).Clicked() && s.win != nil {
			s.win.Minimize()
		}

		closeBtn := winIconButton(c, "win-close", iconClose, pal, true, "关闭", false)
		if busy {
			closeBtn.Disabled(true).Opacity(0.35)
		} else if closeBtn.Clicked() {
			s.quit()
		}
	})
}

func winIconButton(c *ui.Context, key string, ic *ui.SVG, pal setupPalette, dangerHover bool, label string, spinOnHover bool) ui.Element {
	b := ui.ButtonBase(c.Key(key)).Size(28, 28).Center().Radius(8).Label(label).FocusRing(false)
	bg := ui.Transparent
	fg := pal.muted
	scaleTarget := float32(1)
	if b.Pressed() {
		scaleTarget = 0.92
	} else if b.Hovered() {
		scaleTarget = 1.04
	}
	if b.Hovered() {
		if dangerHover {
			bg = pal.danger
			fg = white
		} else {
			bg = pal.hover
			fg = pal.strong
		}
	}
	sc := b.AnimateTo("sc", scaleTarget, microAnim)
	b.Background(b.AnimateColor("bg", bg, colorAnim)).Scale(sc, sc)
	return b.Children(func() {
		icon := ui.Icon(c, ic).Size(14, 14).TextColor(fg)
		if spinOnHover {
			rotTarget := float32(0)
			if b.Hovered() {
				rotTarget = 22
			}
			icon.Rotate(b.AnimateTo("rot", rotTarget, microAnim))
		}
	}).Tooltip(label)
}

func (s *setupApp) heroHeader(c *ui.Context, pal setupPalette, title, subtitle string) {
	ui.Row(c.Key("hero")).AlignItems(ui.Center).Gap(16).Children(func() {
		// Breathing sky-blue halo + gentle AirDrop radio ripple behind the squircle emblem.
		emblem := ui.Box(c.Key("logo-box")).Size(66, 66).Center().Shrink(0)
		emblem.Draw(func(p *ui.Painter, r ui.Rect) {
			pulse := float32(0.5)
			ripplePhase := float32(0)
			if !p.Preferences().ReduceMotion {
				now := p.Now().UnixMilli()
				t := float64(now%3600) / 3600.0 * 2 * math.Pi
				pulse = float32(0.5 + 0.5*math.Sin(t))
				ripplePhase = float32(now%3200) / 3200.0
				p.AnimationFrameRate(30)
			}
			glowA := float32(0.16 + 0.08*pulse)
			if pal.dark {
				glowA = float32(0.26 + 0.10*pulse)
			}
			halo := ui.Rect{X: r.X - 10, Y: r.Y - 10, W: r.W + 20, H: r.H + 20}
			p.FillRadialGradient(halo, ui.RadialGradient{
				Center: ui.Point{X: 0.5, Y: 0.5},
				Radius: (r.W + 20) * 0.5,
				Oklab:  true,
				Stops: []ui.GradientStop{
					{Color: pal.accent.Alpha(glowA), At: 0},
					{Color: pal.orbSecondary.Alpha(glowA * 0.30), At: 0.60},
					{Color: ui.Transparent, At: 1},
				},
			}, 0)

			if !p.Preferences().ReduceMotion {
				cx, cy := r.X+r.W/2, r.Y+r.H/2
				eased := easeOutCubic(ripplePhase)
				var ring ui.Path
				ring.Circle(cx, cy, r.W*0.44+12*eased)
				p.StrokePath(&ring, 1.3, pal.accentLight.Alpha((1-eased)*0.35))
			}
		})
		emblem.Children(func() {
			if bmp := appLogo(); bmp != nil {
				ui.Image(c, bmp).Size(60, 60).Fit(ui.Contain)
			}
		})

		ui.Column(c.Key("hero-text")).Grow(1).MinWidth(0).Gap(5).Children(func() {
			ui.Row(c.Key("hero-title-row")).AlignItems(ui.Center).Gap(9).Children(func() {
				ui.Text(c, title).FontSize(24).FontWeight(700).TextColor(pal.strong).SingleLine()
				if s.version != "" {
					ui.Box(c.Key("ver-pill")).Padding(2, 9).Radius(999).
						Background(pal.accentSoft).Border(1, pal.accent.Alpha(0.24)).Children(func() {
						ui.Text(c, "v"+s.version).FontSize(11.5).FontWeight(600).TextColor(pal.accent).SingleLine()
					})
				}
			})
			ui.Text(c, subtitle).FontSize(12.5).TextColor(pal.muted).SingleLine()
		})
	})
}

func surfaceCard(c *ui.Context, key string, pal setupPalette, pad, gap float32) ui.Element {
	return ui.Column(c.Key(key)).Padding(pad).Gap(gap).Radius(18).
		Background(pal.card).Border(1, pal.border).
		InsetShadow(0, 1, 0, 0, pal.cardHighlight).
		Shadow(0, 14, 34, -8, pal.shadow)
}

func (s *setupApp) installReadyView(c *ui.Context, pal setupPalette) {
	s.refreshDiskSpace()
	s.heroHeader(c, pal, "JustDrop", "让 Windows 与 iPhone、iPad、Mac 实现原生隔空投送")

	if s.existing.Found {
		msg := "检测到本机已安装 JustDrop，将自动保留偏好设置并平滑升级"
		if s.existing.Version != "" {
			msg = fmt.Sprintf("检测到已安装 JustDrop v%s，将自动保留设置并升级到最新版", s.existing.Version)
		}
		ui.Row(c.Key("upgrade-banner")).Padding(8, 12).Radius(11).Gap(8).AlignItems(ui.Center).
			Background(pal.accentSoft).Border(1, pal.accent.Alpha(0.25)).Children(func() {
			ui.Icon(c, iconSparkle).Size(14, 14).TextColor(pal.accent).Shrink(0)
			ui.Text(c, msg).FontSize(12).TextColor(pal.text).Grow(1).Shrink(1).MinWidth(0).SingleLine()
		})
	}

	card := surfaceCard(c, "install-card", pal, 14, 9)
	card.Children(func() {
		// Compact animated device-link wave visual so users instantly see what JustDrop does.
		if !s.customOpen {
			s.transferWaveShowcase(c, pal)
		}

		// 4 crisp capability highlight cards (2x2 grid).
		s.capabilityCards(c, pal)

		ctaLabel := "立即安装"
		if s.existing.Found {
			ctaLabel = "立即升级"
		}
		cta := primaryButton(c, "start-install", ctaLabel, pal.accent, pal.accentLight, pal.accentDeep, pal.accentHover, pal.accentShadow, true)
		if cta.Clicked() {
			s.startInstall(false)
		}

		// Expandable custom options row with spring-rotating chevron.
		toggle := ui.ButtonBase(c.Key("toggle-custom")).Height(32).Padding(0, 8).Radius(9).
			AlignItems(ui.Center).Justify(ui.SpaceBetween).FocusRing(false).Label("自定义安装选项")
		toggleBg := ui.Transparent
		if toggle.Hovered() {
			toggleBg = pal.hover
		}
		toggle.Background(toggle.AnimateColor("bg", toggleBg, colorAnim))
		toggle.Children(func() {
			ui.Row(c.Key("custom-left")).AlignItems(ui.Center).Gap(7).Grow(1).MinWidth(0).Children(func() {
				ui.Icon(c, iconFolder).Size(14, 14).TextColor(pal.muted).Shrink(0)
				ui.Text(c, "自定义安装选项").FontSize(12.5).FontWeight(500).TextColor(pal.text).SingleLine()
				if !s.customOpen {
					ui.Text(c, "· "+s.installDir).FontSize(11.5).TextColor(pal.faint).Grow(1).Shrink(1).MinWidth(0).SingleLine()
				}
			})
			chevAngle := float32(0)
			if s.customOpen {
				chevAngle = 180
			}
			rot := toggle.AnimateTo("chev-rot", chevAngle, panelAnim)
			ui.Icon(c, iconChevronDown).Size(14, 14).TextColor(pal.muted).Shrink(0).Rotate(rot)
		})
		if toggle.Clicked() {
			s.customOpen = !s.customOpen
		}

		if s.customOpen {
			panel := ui.Column(c.Key("custom-panel")).Gap(9).
				Transition(ui.ElementTransition{
					Animation: &panelAnim,
					Enter:     &ui.Motion{Collapse: true, Y: -6, Opacity: 0},
					Exit:      &ui.Motion{Collapse: true, Y: -6, Opacity: 0},
				})
			panel.Children(func() {
				ui.Box(c.Key("custom-sep")).Height(1).Background(pal.border)

				// Directory picker row + disk space detection.
				ui.Column(c.Key("dir-section")).Gap(4).Children(func() {
					ui.Row(c.Key("dir-row")).Gap(8).AlignItems(ui.Center).Children(func() {
						focused := c.Focused(s.dirInput)
						bd := pal.inputBorder
						if focused {
							bd = pal.inputFocus
						}
						box := ui.Row(c.Key("dir-input-box")).Grow(1).Height(32).Padding(0, 10).Radius(9).
							AlignItems(ui.Center).Background(pal.inputBg).Border(1, bd)
						box.Children(func() {
							in := ui.TextInputBase(c.Key("install-dir-input"), &s.installDir).Bind(&s.dirInput).
								Grow(1).MinWidth(0).FontSize(12).TextColor(pal.text).Placeholder("输入或选择安装目录").
								PlaceholderColor(pal.faint).Label("安装目录")
							if in.Changed() {
								s.refreshDiskSpace()
							}
						})
						if secondaryButton(c, "browse-dir", "浏览…", pal).Height(32).Padding(0, 14).Clicked() {
							s.browseDir()
						}
					})

					var parts []string
					if s.bundle != nil && s.bundle.Meta.InstalledSize > 0 {
						parts = append(parts, "预计占用 "+installer.FormatBytes(uint64(s.bundle.Meta.InstalledSize)))
					}
					if s.freeBytesOK {
						parts = append(parts, "目标磁盘可用 "+installer.FormatBytes(s.freeBytes))
					}
					if len(parts) > 0 {
						ui.Text(c, strings.Join(parts, "  ·  ")).FontSize(11).TextColor(pal.faint).SingleLine()
					}
				})

				// User-friendly Chinese install option checkboxes.
				ui.Column(c.Key("options-col")).Gap(4).Children(func() {
					ui.Row(c.Key("options-row-1")).Gap(18).AlignItems(ui.Center).Children(func() {
						if optionCheck(c, "opt-autostart", "开机自动静默运行", &s.autoStart, pal) {
							s.autoStartTouched = true
						}
						optionCheck(c, "opt-desktop", "创建桌面快捷方式", &s.desktopShortcut, pal)
					})
					ui.Row(c.Key("options-row-2")).Gap(18).AlignItems(ui.Center).Children(func() {
						optionCheck(c, "opt-contextmenu", "添加文件右键「使用 JustDrop 发送」菜单", &s.contextMenu, pal)
					})
				})

				// Plain-language built-in Wi-Fi driver support reassurance (zero jargon).
				ui.Row(c.Key("wifi-support-note")).Padding(8, 10).Radius(10).Gap(8).AlignItems(ui.Center).
					Background(pal.cardAlt).Border(1, pal.border).Children(func() {
					ui.Icon(c, iconInfo).Size(14, 14).TextColor(pal.accent).Shrink(0)
					ui.Text(c, "已内置无线网卡支持组件：安装不会改动现有电脑 Wi-Fi，仅在您主动启用内置网卡模式时按需生效，且随时可一键恢复。").
						FontSize(11).TextColor(pal.muted).Grow(1).Shrink(1).MinWidth(0)
				})
			})
		}
	})

	// Clean footer with clickable MIT license link (no forced English EULA wall).
	ui.Row(c.Key("footer-hint")).Justify(ui.SpaceBetween).AlignItems(ui.Center).Padding(0, 4).Children(func() {
		ui.Row(c.Key("footer-license")).AlignItems(ui.Center).Gap(4).Children(func() {
			ui.Text(c, "独立开源项目 · 遵循").FontSize(11.5).TextColor(pal.faint).SingleLine()
			link := ui.ButtonBase(c.Key("mit-link")).Padding(1, 3).Radius(4).FocusRing(false).Label("MIT 开源协议")
			linkCol := pal.accent
			if link.Hovered() {
				linkCol = pal.accentHover
			}
			link.Children(func() {
				ui.Text(c, "MIT 开源协议").FontSize(11.5).FontWeight(500).TextColor(linkCol).SingleLine()
			})
			if link.Clicked() {
				s.openExternalURL(installer.LicenseURL)
			}
		})
		ui.Text(c, "安装后台服务将使用管理员权限").FontSize(11.5).TextColor(pal.faint).SingleLine()
	})
}

// transferWaveShowcase renders a compact animated device-to-device AirDrop
// visual connecting Windows and Apple devices with gliding luminous pulses.
func (s *setupApp) transferWaveShowcase(c *ui.Context, pal setupPalette) {
	strip := ui.Row(c.Key("transfer-showcase")).Height(40).Padding(0, 12).Radius(12).
		AlignItems(ui.Center).Gap(10).Background(pal.cardAlt).Border(1, pal.border)
	strip.Children(func() {
		ui.Row(c.Key("dev-win")).AlignItems(ui.Center).Gap(6).Shrink(0).Children(func() {
			ui.Box(c.Key("dev-win-ic")).Size(24, 24).Radius(7).Center().Background(pal.accentSoft).Children(func() {
				ui.Icon(c, iconLaptop).Size(13, 13).TextColor(pal.accent)
			})
			ui.Text(c, "Windows 电脑").FontSize(12).FontWeight(600).TextColor(pal.strong).SingleLine()
		})

		// Animated bridge between devices.
		bridge := ui.Box(c.Key("dev-bridge")).Grow(1).Height(26)
		bridge.Draw(func(p *ui.Painter, r ui.Rect) {
			cy := r.Y + r.H/2
			x1 := r.X + 4
			x2 := r.X + r.W - 4
			if x2 <= x1 {
				return
			}
			// Base gradient beam.
			beam := ui.Rect{X: x1, Y: cy - 1, W: x2 - x1, H: 2}
			p.FillGradient(beam, ui.LinearGradient{
				Angle: 90,
				Oklab: true,
				Stops: []ui.GradientStop{
					{Color: pal.accent.Alpha(0.18), At: 0},
					{Color: pal.accentLight.Alpha(0.45), At: 0.5},
					{Color: pal.orbSecondary.Alpha(0.18), At: 1},
				},
			}, 1)

			// Expanding center radio ripples + gliding data beads.
			t1 := float32(0.35)
			t2 := float32(0.75)
			if !p.Preferences().ReduceMotion {
				now := p.Now().UnixMilli()
				t1 = float32(now%2200) / 2200.0
				t2 = float32((now+1100)%2200) / 2200.0
				p.AnimationFrameRate(30)
			}

			midX := (x1 + x2) / 2
			for _, phase := range []float32{t1, t2} {
				e := easeOutCubic(phase)
				var ripple ui.Path
				ripple.Circle(midX, cy, 4+8.5*e)
				p.StrokePath(&ripple, 1.2, pal.accentLight.Alpha((1-e)*0.55))
			}

			// Forward traveling droplet (Windows -> Apple).
			px1 := x1 + (x2-x1)*t1
			alpha1 := float32(math.Sin(float64(t1) * math.Pi))
			var dot1 ui.Path
			dot1.Circle(px1, cy, 3.0)
			p.FillPath(&dot1, pal.accent.Alpha(0.88*alpha1))

			// Return traveling droplet (Apple -> Windows).
			px2 := x2 - (x2-x1)*t2
			alpha2 := float32(math.Sin(float64(t2) * math.Pi))
			var dot2 ui.Path
			dot2.Circle(px2, cy, 2.6)
			p.FillPath(&dot2, pal.orbSecondary.Alpha(0.82*alpha2))
		})

		ui.Row(c.Key("dev-apple")).AlignItems(ui.Center).Gap(6).Shrink(0).Children(func() {
			ui.Text(c, "iPhone / iPad / Mac").FontSize(12).FontWeight(600).TextColor(pal.strong).SingleLine()
			ui.Box(c.Key("dev-apple-ic")).Size(24, 24).Radius(7).Center().Background(pal.orbSecondary.Alpha(0.14)).Children(func() {
				ui.Icon(c, iconPhone).Size(13, 13).TextColor(pal.orbSecondary)
			})
		})
	})
}

func (s *setupApp) capabilityCards(c *ui.Context, pal setupPalette) {
	ui.Column(c.Key("cap-grid")).Gap(7).Children(func() {
		for rowIdx := 0; rowIdx < len(justdropHighlights); rowIdx += 2 {
			ui.Row(c.Key(fmt.Sprintf("cap-row-%d", rowIdx))).Gap(8).Children(func() {
				for _, item := range justdropHighlights[rowIdx:min(rowIdx+2, len(justdropHighlights))] {
					cardBg := pal.cardAlt
					badgeBg := item.color.Alpha(0.14)
					if !pal.dark {
						badgeBg = item.color.Alpha(0.11)
					}
					ui.Row(c.Key("cap-"+item.id)).Grow(1).MinWidth(0).Height(46).Padding(0, 10).Radius(11).
						AlignItems(ui.Center).Gap(9).Background(cardBg).Border(1, pal.border).Children(func() {
						ui.Box(c.Key("cap-ic-"+item.id)).Size(28, 28).Radius(8).Center().Shrink(0).
							Background(badgeBg).Children(func() {
							ui.Icon(c, item.icon).Size(14, 14).TextColor(item.color)
						})
						ui.Column(c.Key("cap-txt-"+item.id)).Grow(1).MinWidth(0).Gap(1).Children(func() {
							ui.Text(c, item.title).FontSize(12.5).FontWeight(600).TextColor(pal.strong).SingleLine()
							ui.Text(c, item.summary).FontSize(10.5).TextColor(pal.muted).SingleLine()
						})
					})
				}
			})
		}
	})
}

func (s *setupApp) confirmCloseView(c *ui.Context, pal setupPalette) {
	action := "安装"
	if s.uninstallMode {
		action = "卸载"
	}
	card := surfaceCard(c, "confirm-close-card", pal, 24, 16)
	card.Children(func() {
		ui.Row(c.Key("cc-head")).Gap(14).AlignItems(ui.Center).Children(func() {
			ui.Box(c.Key("cc-badge")).Size(46, 46).Radius(13).Center().Background(pal.warningSoft).Shrink(0).Children(func() {
				ui.Icon(c, iconAlert).Size(22, 22).TextColor(pal.warning)
			})
			ui.Column(c.Key("cc-titles")).Gap(3).Grow(1).MinWidth(0).Children(func() {
				ui.Text(c, "检测到 JustDrop 正在运行").FontSize(17).FontWeight(700).TextColor(pal.strong)
				ui.Text(c, fmt.Sprintf("需要先关闭正在运行的 JustDrop，再继续%s。", action)).FontSize(12.5).TextColor(pal.muted)
			})
		})
		ui.Row(c.Key("cc-actions")).Gap(10).Justify(ui.End).Children(func() {
			if secondaryButton(c, "cc-back", "返回", pal).Height(38).Padding(0, 18).Clicked() {
				if s.uninstallMode {
					s.screen = screenUninstallReady
				} else {
					s.screen = screenInstallReady
				}
			}
			if primaryButton(c, "cc-continue", "关闭 JustDrop 并继续", pal.accent, pal.accentLight, pal.accentDeep, pal.accentHover, pal.accentShadow, false).Height(38).Padding(0, 20).Clicked() {
				if s.uninstallMode {
					s.startUninstall(true)
				} else {
					s.startInstall(true)
				}
			}
		})
	})
}

func (s *setupApp) progressView(c *ui.Context, pal setupPalette, heading string, prog installer.Progress, uninstall bool) {
	frac := prog.Fraction
	if frac < 0 {
		frac = 0
	}
	if frac > 1 {
		frac = 1
	}
	pct := int(math.Round(float64(frac) * 100))

	card := surfaceCard(c, "progress-card", pal, 24, 18)
	card.Children(func() {
		ui.Row(c.Key("prog-head")).AlignItems(ui.Center).Gap(14).Children(func() {
			// App icon surrounded by a 60fps smoothly rotating luminous sky-blue orbital ring.
			orbit := ui.Box(c.Key("prog-logo")).Size(58, 58).Center().Shrink(0)
			orbit.Draw(func(p *ui.Painter, r ui.Rect) {
				angle := float32(0)
				if !p.Preferences().ReduceMotion {
					angle = float32(p.Now().UnixMilli()%1800) / 1800.0 * 360.0
					p.AnimationFrameRate(60)
				}
				cx, cy := r.X+r.W/2, r.Y+r.H/2
				rad := r.W/2 - 2.5

				var track ui.Path
				track.Circle(cx, cy, rad)
				p.StrokePath(&track, 2.2, pal.border)

				var ring ui.Path
				ring.Circle(cx, cy, rad)
				p.StrokePathConicGradient(&ring, 2.6, ui.ConicGradient{
					Angle: angle,
					Oklab: true,
					Stops: []ui.GradientStop{
						{Color: ui.Transparent, At: 0},
						{Color: pal.accent.Alpha(0.20), At: 0.42},
						{Color: pal.accentLight, At: 0.88},
						{Color: white.Alpha(0.95), At: 0.97},
						{Color: ui.Transparent, At: 1},
					},
				})
			})
			orbit.Children(func() {
				if bmp := appLogo(); bmp != nil {
					ui.Image(c, bmp).Size(44, 44).Fit(ui.Contain)
				}
			})

			ui.Column(c.Key("prog-titles")).Grow(1).MinWidth(0).Gap(3).Children(func() {
				ui.Text(c, heading).FontSize(17.5).FontWeight(700).TextColor(pal.strong).SingleLine()
				stage := prog.Stage
				if stage == "" {
					stage = "正在处理…"
				}
				ui.Text(c, stage).FontSize(12.5).TextColor(pal.muted).SingleLine()
			})
			ui.Text(c, fmt.Sprintf("%d%%", pct)).FontSize(23).FontWeight(700).TextColor(pal.accent).SingleLine()
		})

		// Spring-interpolated liquid shimmer progress bar.
		track := ui.Box(c.Key("prog-track")).Height(10).Radius(999).Clip().Background(pal.hover)
		animFrac := track.AnimateTo("frac", frac, ui.Animation{Spring: ui.SpringOptions{Duration: 320 * time.Millisecond}})
		track.Draw(func(p *ui.Painter, r ui.Rect) {
			w := r.W * animFrac
			if w <= 0 {
				return
			}
			if w < r.H {
				w = r.H
			}
			fillRect := ui.Rect{X: r.X, Y: r.Y, W: w, H: r.H}
			p.FillGradient(fillRect, ui.LinearGradient{
				Angle: 90,
				Oklab: true,
				Stops: []ui.GradientStop{
					{Color: pal.accentDeep, At: 0},
					{Color: pal.accent, At: 0.62},
					{Color: pal.accentLight, At: 1},
				},
			}, r.H/2)

			if !p.Preferences().ReduceMotion {
				t := float32(p.Now().UnixMilli()%1500) / 1500.0
				p.AnimationFrameRate(60)
				p.Clip(fillRect, r.H/2, func() {
					shimmerW := max(r.W*0.32, 68)
					sx := r.X - shimmerW + (w+shimmerW*1.6)*t
					p.FillGradient(ui.Rect{X: sx, Y: r.Y, W: shimmerW, H: r.H}, ui.LinearGradient{
						Angle: 90,
						Stops: []ui.GradientStop{
							{Color: ui.Transparent, At: 0},
							{Color: white.Alpha(0.42), At: 0.5},
							{Color: ui.Transparent, At: 1},
						},
					}, 0)
				})
				tipR := ui.Rect{X: r.X + w - r.H + 1, Y: r.Y + 1.5, W: r.H - 3, H: r.H - 3}
				p.Fill(tipR, white.Alpha(0.72), (r.H-3)/2)
			}
		})

		// 3-step live milestone pills (concise 6-7 char labels for crisp fit at 560px).
		steps := [3]string{"解压程序文件", "配置服务与安全", "快捷方式与菜单"}
		activeIdx := 0
		if uninstall {
			steps = [3]string{"恢复网络与服务", "清理菜单与注册", "删除程序文件"}
			if frac >= 0.72 {
				activeIdx = 2
			} else if frac >= 0.45 {
				activeIdx = 1
			}
		} else {
			if frac >= 0.84 {
				activeIdx = 2
			} else if frac >= 0.62 {
				activeIdx = 1
			}
		}
		ui.Row(c.Key("prog-steps")).Gap(7).Justify(ui.SpaceBetween).Children(func() {
			for i, label := range steps {
				done := i < activeIdx || frac >= 0.99
				active := i == activeIdx && !done
				chipBg := pal.cardAlt
				chipBd := pal.border
				textCol := pal.faint
				if done {
					chipBg = pal.successSoft
					chipBd = pal.success.Alpha(0.24)
					textCol = pal.success
				} else if active {
					chipBg = pal.accentSoft
					chipBd = pal.accent.Alpha(0.30)
					textCol = pal.accent
				}
				ui.Row(c.Key(fmt.Sprintf("step-%d", i))).Grow(1).Padding(6, 7).Radius(9).Gap(5).
					AlignItems(ui.Center).Justify(ui.Center).Background(chipBg).Border(1, chipBd).Children(func() {
					if done {
						ui.Icon(c, iconCheck).Size(12, 12).TextColor(pal.success).Shrink(0)
					} else {
						dot := ui.Box(c.Key(fmt.Sprintf("step-dot-%d", i))).Size(8, 8).Shrink(0)
						dot.Draw(func(p *ui.Painter, r ui.Rect) {
							cx, cy := r.X+r.W/2, r.Y+r.H/2
							col := pal.faint
							if active {
								col = pal.accent
								if !p.Preferences().ReduceMotion {
									t := float64(p.Now().UnixMilli()%1200) / 1200.0
									p.AnimationFrameRate(30)
									ringR := float32(2.6 + 3.0*t)
									var halo ui.Path
									halo.Circle(cx, cy, ringR)
									p.StrokePath(&halo, 1.2, col.Alpha(float32(1-t)*0.65))
								}
							}
							var core ui.Path
							core.Circle(cx, cy, 2.8)
							p.FillPath(&core, col)
						})
					}
					ui.Text(c, label).FontSize(10.5).FontWeight(500).TextColor(textCol).SingleLine()
				})
			}
		})

		detail := prog.Detail
		if detail == "" {
			detail = "请稍候，马上就好…"
		}
		ui.Text(c, detail).FontSize(11.5).TextColor(pal.faint).SingleLine()
	})
}

func (s *setupApp) installDoneView(c *ui.Context, pal setupPalette, enteredAt time.Time) {
	dir := s.finalInstallDir
	if dir == "" {
		dir = s.installDir
	}
	s.mu.Lock()
	cmRes := s.contextMenuResult
	s.mu.Unlock()

	card := surfaceCard(c, "done-card", pal, 24, 16)
	card.Children(func() {
		ui.Row(c.Key("done-head")).Gap(16).AlignItems(ui.Center).Children(func() {
			celebrationBadge(c, "done-badge", pal, enteredAt, true)
			ui.Column(c.Key("done-titles")).Gap(4).Grow(1).MinWidth(0).Children(func() {
				ui.Text(c, "JustDrop 安装完成").FontSize(20).FontWeight(700).TextColor(pal.strong)
				ui.Text(c, "后台服务与安全规则已就绪，现在即可与附近的苹果设备互传文件。").FontSize(12.5).TextColor(pal.muted)
			})
		})

		ui.Column(c.Key("done-path-box")).Padding(10, 12).Radius(11).Gap(3).
			Background(pal.cardAlt).Border(1, pal.border).Children(func() {
			ui.Text(c, "安装位置").FontSize(11).TextColor(pal.faint)
			ui.Text(c, dir).FontSize(12).TextColor(pal.text).Selectable()
		})

		if cmRes.Note != "" {
			noteBg := pal.successSoft
			noteBd := pal.success.Alpha(0.24)
			noteCol := pal.success
			noteIcon := iconCheck
			if cmRes.Mode == "classic" || cmRes.Mode == "unavailable" {
				noteBg = pal.accentSoft
				noteBd = pal.accent.Alpha(0.24)
				noteCol = pal.accent
				noteIcon = iconInfo
			}
			ui.Row(c.Key("done-cm-note")).Padding(8, 11).Radius(10).Gap(7).AlignItems(ui.Center).
				Background(noteBg).Border(1, noteBd).Children(func() {
				ui.Icon(c, noteIcon).Size(13, 13).TextColor(noteCol).Shrink(0)
				ui.Text(c, cmRes.Note).FontSize(11.5).TextColor(pal.text).Grow(1).Shrink(1).MinWidth(0)
			})
		}

		ui.Row(c.Key("done-actions")).Gap(10).Children(func() {
			if primaryButton(c, "done-launch", "立即启动 JustDrop", pal.accent, pal.accentLight, pal.accentDeep, pal.accentHover, pal.accentShadow, true).Grow(1).Clicked() {
				s.launchAndQuit()
			}
			if secondaryButton(c, "done-close", "完成", pal).Height(44).Padding(0, 22).Clicked() {
				s.quit()
			}
		})
	})
}

// celebrationBadge draws an animated badge with an expanding pulse ring,
// self-drawing checkmark path, and micro-sparkle burst.
func celebrationBadge(c *ui.Context, key string, pal setupPalette, enteredAt time.Time, drawCheck bool) {
	badge := ui.Box(c.Key(key)).Size(54, 54).Center().Shrink(0)
	badge.Draw(func(p *ui.Painter, r ui.Rect) {
		const totalDur = 1.35
		elapsed := totalDur
		if !p.Preferences().ReduceMotion && !enteredAt.IsZero() {
			sec := p.Now().Sub(enteredAt).Seconds()
			if sec < 0 {
				sec = 0
			}
			elapsed = sec
			if elapsed < totalDur {
				p.AnimationFrameRate(60)
			}
		}

		cx, cy := r.X+r.W/2, r.Y+r.H/2

		// 1. Expanding celebratory ripple ring.
		if elapsed < 0.72 {
			rt := float32(elapsed / 0.72)
			eased := easeOutCubic(rt)
			var ripple ui.Path
			ripple.Circle(cx, cy, r.W*0.48+20*eased)
			p.StrokePath(&ripple, 2.2*(1-eased)+0.5, pal.success.Alpha((1-eased)*0.55))
		}

		// 2. Micro-sparkle particle burst.
		if elapsed > 0.04 && elapsed < 1.25 {
			st := float32((elapsed - 0.04) / 1.21)
			ease := easeOutCubic(st)
			fade := float32(1.0)
			if st > 0.52 {
				fade = 1 - (st-0.52)/0.48
			}
			colors := [...]ui.Color{
				pal.accent,
				pal.success,
				pal.accentLight,
				pal.orbSecondary,
				ui.Hex("#fbbf24"),
			}
			const count = 10
			baseR := r.W * 0.56
			for i := 0; i < count; i++ {
				ang := float64(i)*(2*math.Pi/count) - math.Pi/2 + 0.18
				travel := float32(14 + (i%3)*5)
				px := cx + float32(math.Cos(ang))*(baseR+travel*ease)
				py := cy + float32(math.Sin(ang))*(baseR+travel*ease) + 6*st*st
				dotR := float32(2.3 - 0.7*st)
				var dot ui.Path
				dot.Circle(px, py, max(dotR, 0.8))
				p.FillPath(&dot, colors[i%len(colors)].Alpha(fade*0.85))
			}
		}

		// 3. Soft emerald rounded squircle badge with spring pop-in.
		pop := float32(1)
		if elapsed < 0.42 {
			pop = easeOutBack(float32(elapsed / 0.42))
		}
		bw := r.W * pop
		bh := r.H * pop
		box := ui.Rect{X: cx - bw/2, Y: cy - bh/2, W: bw, H: bh}
		p.Fill(box, pal.successSoft, 15*pop)
		p.Stroke(box, pal.success.Alpha(0.28), 15*pop, 1.1)

		// 4. Self-drawing checkmark via Path.Trim.
		if drawCheck {
			ct := float32(1)
			if elapsed < 0.08 {
				ct = 0
			} else if elapsed < 0.48 {
				ct = easeOutCubic(float32((elapsed - 0.08) / 0.40))
			}
			if ct > 0.01 {
				var check ui.Path
				check.Cap(ui.RoundCap).Join(ui.RoundJoin)
				check.MoveTo(cx-9.5, cy+0.5).LineTo(cx-2.5, cy+7.5).LineTo(cx+10.5, cy-6.5)
				if ct < 1 {
					check.Trim(0, ct)
				}
				p.StrokePath(&check, 3.0, pal.success)
			}
		}
	})
	if !drawCheck {
		badge.Children(func() {
			ui.Icon(c, iconTrash).Size(22, 22).TextColor(pal.success)
		})
	}
}

func (s *setupApp) uninstallReadyView(c *ui.Context, pal setupPalette) {
	s.heroHeader(c, pal, "卸载 JustDrop", "卸载前将自动恢复 Windows Wi-Fi 并清理后台服务与右键菜单")

	card := surfaceCard(c, "uninst-card", pal, 18, 13)
	card.Children(func() {
		ui.Column(c.Key("uninst-dir")).Padding(10, 12).Radius(11).Gap(3).
			Background(pal.cardAlt).Border(1, pal.border).Children(func() {
			ui.Text(c, "安装目录").FontSize(11).TextColor(pal.faint)
			ui.Text(c, s.installDir).FontSize(12).TextColor(pal.text).Selectable()
		})

		ui.Row(c.Key("uninst-safety-box")).Padding(9, 12).Radius(11).Gap(9).AlignItems(ui.Center).
			Background(pal.accentSoft).Border(1, pal.accent.Alpha(0.22)).Children(func() {
			ui.Icon(c, iconShieldWifi).Size(16, 16).TextColor(pal.accent).Shrink(0)
			ui.Text(c, "安全卸载顺序：先恢复系统原厂 Wi-Fi 与防火墙规则，再停止移除后台服务与快捷方式，确保网络不受影响。").
				FontSize(11.5).TextColor(pal.text).Grow(1).Shrink(1).MinWidth(0)
		})

		ui.Row(c.Key("uninst-userdata-row")).Padding(10, 12).Radius(11).Gap(10).AlignItems(ui.Center).
			Background(pal.cardAlt).Border(1, pal.border).Children(func() {
			ui.Column(c.Key("uu-text")).Grow(1).MinWidth(0).Gap(2).Children(func() {
				ui.Text(c, "同时清除本机设置与记录").FontSize(13).FontWeight(500).TextColor(pal.text)
				ui.Text(c, "不开启则保留您的偏好配置与历史传输记录，重装后可自动恢复").FontSize(11.5).TextColor(pal.faint)
			})
			ui.Switch(c.Key("opt-userdata"), &s.removeUserData).Label("同时清除本机设置与记录")
		})

		ui.Row(c.Key("uninst-actions")).Gap(10).Children(func() {
			if secondaryButton(c, "uninst-cancel", "取消", pal).Height(44).Padding(0, 22).Clicked() {
				s.quit()
			}
			btn := primaryButton(c, "uninst-confirm", "确认卸载", pal.danger, pal.dangerLight, pal.dangerDeep, pal.dangerHover, pal.dangerSoft, false).Grow(1)
			if btn.Clicked() {
				s.startUninstall(false)
			}
		})
	})
}

func (s *setupApp) uninstallDoneView(c *ui.Context, pal setupPalette, enteredAt time.Time) {
	card := surfaceCard(c, "uninst-done-card", pal, 24, 18)
	card.Children(func() {
		ui.Row(c.Key("ud-head")).Gap(16).AlignItems(ui.Center).Children(func() {
			celebrationBadge(c, "ud-badge", pal, enteredAt, false)
			ui.Column(c.Key("ud-titles")).Gap(3).Grow(1).MinWidth(0).Children(func() {
				ui.Text(c, "已卸载 JustDrop").FontSize(19).FontWeight(700).TextColor(pal.strong)
				ui.Text(c, "系统 Wi-Fi 已确认恢复，后台服务、右键菜单及程序文件已全部清理完成。").FontSize(12.5).TextColor(pal.muted)
			})
		})
		if primaryButton(c, "ud-close", "完成", pal.accent, pal.accentLight, pal.accentDeep, pal.accentHover, pal.accentShadow, false).Clicked() {
			s.quit()
		}
	})
}

func (s *setupApp) errorView(c *ui.Context, pal setupPalette, errMsg string) {
	title := "安装未能完成"
	if s.uninstallMode {
		title = "卸载未能完成"
	}
	card := surfaceCard(c, "err-card", pal, 24, 16)
	card.Children(func() {
		ui.Row(c.Key("err-head")).Gap(14).AlignItems(ui.Center).Children(func() {
			ui.Box(c.Key("err-badge")).Size(46, 46).Radius(13).Center().Background(pal.dangerSoft).Shrink(0).Children(func() {
				ui.Icon(c, iconAlert).Size(22, 22).TextColor(pal.danger)
			})
			ui.Column(c.Key("err-titles")).Gap(3).Grow(1).MinWidth(0).Children(func() {
				ui.Text(c, title).FontSize(18).FontWeight(700).TextColor(pal.strong)
				ui.Text(c, "请查看下方原因后点击重试。").FontSize(12.5).TextColor(pal.muted)
			})
		})
		ui.Box(c.Key("err-detail")).Padding(10, 12).Radius(11).Background(pal.cardAlt).Border(1, pal.border).Children(func() {
			ui.Text(c, errMsg).FontSize(12).TextColor(pal.danger).Selectable()
		})
		ui.Row(c.Key("err-actions")).Gap(10).Justify(ui.End).Children(func() {
			if secondaryButton(c, "err-close", "关闭", pal).Height(38).Padding(0, 18).Clicked() {
				s.quit()
			}
			if primaryButton(c, "err-retry", "重试", pal.accent, pal.accentLight, pal.accentDeep, pal.accentHover, pal.accentShadow, false).Height(38).Padding(0, 22).Clicked() {
				if s.uninstallMode {
					s.screen = screenUninstallReady
				} else {
					s.screen = screenInstallReady
				}
			}
		})
	})
}

func primaryButton(c *ui.Context, key, label string, base, light, deep, hover, shadow ui.Color, sheen bool) ui.Element {
	b := ui.ButtonBase(c.Key(key)).Height(44).Center().Radius(12).Clip().Label(label).FocusRing(false)
	hovered := b.Hovered()
	pressed := b.Pressed()

	scaleTarget := float32(1)
	if pressed {
		scaleTarget = 0.985
	} else if hovered {
		scaleTarget = 1.012
	}
	sc := b.AnimateTo("sc", scaleTarget, microAnim)

	topCol := light
	midCol := base
	botCol := deep
	if hovered {
		topCol = hover
		midCol = light
		botCol = base
	}
	cTop := b.AnimateColor("top", topCol, colorAnim)
	cMid := b.AnimateColor("mid", midCol, colorAnim)
	cBot := b.AnimateColor("bot", botCol, colorAnim)

	b.Scale(sc, sc).Shadow(0, 10, 24, -6, shadow).
		InsetShadow(0, 1, 0, 0, white.Alpha(0.24)).
		Draw(func(p *ui.Painter, r ui.Rect) {
			p.FillGradient(r, ui.LinearGradient{
				Angle: 125,
				Oklab: true,
				Stops: []ui.GradientStop{
					{Color: cTop, At: 0},
					{Color: cMid, At: 0.55},
					{Color: cBot, At: 1},
				},
			}, 12)

			if sheen && !p.Preferences().ReduceMotion {
				const cycleMs = 4600
				const glideMs = 950
				ms := p.Now().UnixMilli() % cycleMs
				if ms < glideMs {
					t := easeOutCubic(float32(ms) / float32(glideMs))
					bandW := max(r.W*0.36, 110)
					sx := r.X - bandW + (r.W+bandW*1.6)*t
					p.Clip(r, 12, func() {
						p.FillGradient(ui.Rect{X: sx, Y: r.Y, W: bandW, H: r.H}, ui.LinearGradient{
							Angle: 108,
							Stops: []ui.GradientStop{
								{Color: ui.Transparent, At: 0},
								{Color: white.Alpha(0.26), At: 0.5},
								{Color: ui.Transparent, At: 1},
							},
						}, 0)
					})
					p.AnimationFrameRate(60)
				} else {
					p.After(time.Duration(cycleMs-ms) * time.Millisecond)
				}
			}
		})

	return b.Children(func() {
		ui.Text(c, label).FontSize(14.5).FontWeight(600).TextColor(white).SingleLine()
	})
}

func secondaryButton(c *ui.Context, key, label string, pal setupPalette) ui.Element {
	b := ui.ButtonBase(c.Key(key)).Center().Radius(11).Label(label).FocusRing(false).Border(1, pal.border)
	fill := pal.cardAlt
	scaleTarget := float32(1)
	if b.Pressed() {
		fill = pal.press
		scaleTarget = 0.98
	} else if b.Hovered() {
		fill = pal.hover
		scaleTarget = 1.01
	}
	sc := b.AnimateTo("sc", scaleTarget, microAnim)
	b.Background(b.AnimateColor("bg", fill, colorAnim)).Scale(sc, sc)
	return b.Children(func() {
		ui.Text(c, label).FontSize(13).FontWeight(500).TextColor(pal.text).SingleLine()
	})
}

func optionCheck(c *ui.Context, key, label string, val *bool, pal setupPalette) bool {
	b := ui.ButtonBase(c.Key(key)).Role(ui.RoleCheckBox).Checked(*val).Label(label).
		Gap(8).AlignItems(ui.Center).Padding(3, 2).Radius(6).FocusRing(false)
	b.Children(func() {
		box := ui.Box(c.Key(key+"-box")).Size(16, 16).Radius(5).Center().Shrink(0)
		targetBg := pal.inputBg
		if *val {
			targetBg = pal.accent
		}
		box.Background(box.AnimateColor("bg", targetBg, colorAnim))
		if *val {
			pop := box.AnimateTo("pop", 1, microAnim)
			box.Scale(pop, pop).Children(func() {
				ui.Icon(c, iconCheck).Size(11, 11).TextColor(white)
			})
		} else {
			box.AnimateTo("pop", 0.92, microAnim)
			box.Border(1.2, pal.inputBorder)
		}
		ui.Text(c, label).FontSize(12).TextColor(pal.text).SingleLine()
	})
	if b.Clicked() {
		*val = !*val
		return true
	}
	return false
}

func easeOutCubic(t float32) float32 {
	if t <= 0 {
		return 0
	}
	if t >= 1 {
		return 1
	}
	inv := 1 - t
	return 1 - inv*inv*inv
}

func easeOutBack(t float32) float32 {
	if t <= 0 {
		return 0
	}
	if t >= 1 {
		return 1
	}
	const c1 = 1.70158
	const c3 = c1 + 1
	x := t - 1
	return 1 + c3*x*x*x + c1*x*x
}
