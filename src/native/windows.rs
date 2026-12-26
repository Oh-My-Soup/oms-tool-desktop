//! Zero-`unsafe` Windows native desktop backend (`WindowsNativeDesktopBackend`) bridging confined
//! PowerShell (`pwsh`/`powershell`) host utilities: `System.Drawing.Graphics.CopyFromScreen`
//! full/region capture, `System.Windows.Automation` UIA bounded tree, actions & menu bar
//! inspection, Win32 foreground/window bounds & secure-desktop detection, `SendInput`/`SendKeys`
//! input over `stdin`, `Get-Process`/`Start-Process` app list/launch, and
//! `SetThreadExecutionState` display-awake holds (`#![forbid(unsafe_code)]`).

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::{
    apps::{
        CaptureRegion, DesktopApp, LaunchAppRequest, LaunchedApp, MAX_APP_LIST_ENTRIES,
        MAX_MENU_DEPTH, MAX_MENU_ITEMS, MenuBarSnapshot,
    },
    coords::DisplayMappedPoint,
    display_awake::{DisplayAwakeConfig, DisplayAwakeHold},
    keys::{GestureSpec, ParsedKeychord},
    native::{
        runner::{CommandRunner, CommandSpec, HostCommandRunner, ScopedProcessDisplayAwakeLease},
        windows_parse::{
            PS_READ_STDIN_UTF8, build_windows_gesture_ps, decode_base64_png_stdout,
            escape_sendkeys_literal, format_windows_sendkeys_chord, parse_ps_array_or_single,
            parse_windows_menu_bar_json, parse_windows_secure_input_probe, parse_windows_uia_json,
            ps_utf8_from_base64_expr,
        },
    },
    png_codec::decode_png_to_rgba,
    supervisor::DesktopBackend,
    types::{
        AxNode, CapturedFrame, DesktopDisplay, DesktopError, DesktopWindow, FeatureCaps, FrontApp,
        ScreenState,
    },
};

/// Default bounded Windows `UIAutomation` traversal depth (`CS-37`).
pub const DEFAULT_WINDOWS_UIA_MAX_DEPTH: usize = 12;

/// Maximum bounded Windows `UIAutomation` node count parsed per window (`CS-37`).
pub const DEFAULT_WINDOWS_UIA_MAX_NODES: usize = 1024;

/// Selected Windows PowerShell host executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsShellTool {
    Pwsh,
    PowerShell,
}

impl WindowsShellTool {
    pub const fn program_name(self) -> &'static str {
        match self {
            Self::Pwsh => "pwsh",
            Self::PowerShell => "powershell",
        }
    }
}

/// Discovered Windows PowerShell host utility probed by [`WindowsNativeDesktopBackend::detect_with_runner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsToolChain {
    pub shell_tool: WindowsShellTool,
    pub shell_path: String,
}

/// Pure-Rust zero-`unsafe` Windows native desktop backend operating through confined PowerShell bridges.
#[derive(Debug)]
pub struct WindowsNativeDesktopBackend<R: CommandRunner = HostCommandRunner> {
    runner: R,
    toolchain: WindowsToolChain,
    max_ax_depth: usize,
    max_ax_nodes: usize,
    next_hold_seq: AtomicU64,
}

impl WindowsNativeDesktopBackend<HostCommandRunner> {
    /// Detect `pwsh` or `powershell` on the current Windows host, failing closed with a clear
    /// diagnostic if neither is present.
    pub fn detect() -> Result<Self, DesktopError> {
        Self::detect_with_runner(HostCommandRunner::new())
    }
}

impl<R: CommandRunner> WindowsNativeDesktopBackend<R> {
    /// Detect Windows PowerShell through a custom [`CommandRunner`].
    pub fn detect_with_runner(runner: R) -> Result<Self, DesktopError> {
        let detected = runner
            .which("pwsh")
            .map(|path| (WindowsShellTool::Pwsh, path))
            .or_else(|| {
                runner
                    .which("powershell")
                    .map(|path| (WindowsShellTool::PowerShell, path))
            });
        let Some((shell_tool, shell_path)) = detected else {
            return Err(DesktopError::Backend(
                "Windows native desktop backend unavailable; missing required host utility (`pwsh` or `powershell` on PATH)"
                    .to_owned(),
            ));
        };
        Ok(Self {
            runner,
            toolchain: WindowsToolChain {
                shell_tool,
                shell_path,
            },
            max_ax_depth: DEFAULT_WINDOWS_UIA_MAX_DEPTH,
            max_ax_nodes: DEFAULT_WINDOWS_UIA_MAX_NODES,
            next_hold_seq: AtomicU64::new(1),
        })
    }

    pub fn toolchain(&self) -> &WindowsToolChain {
        &self.toolchain
    }

    pub fn runner(&self) -> &R {
        &self.runner
    }

    pub fn with_ax_limits(mut self, max_depth: usize, max_nodes: usize) -> Self {
        self.max_ax_depth = max_depth.clamp(1, 32);
        self.max_ax_nodes = max_nodes.clamp(1, 4096);
        self
    }

    /// Wrap a PowerShell script in a non-interactive, profile-free [`CommandSpec`].
    pub fn build_powershell_command(&self, script: &str) -> CommandSpec {
        CommandSpec::new(
            self.toolchain.shell_tool.program_name(),
            [
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ],
        )
    }

    /// Build the PowerShell `System.Drawing.Graphics.CopyFromScreen` capture command for a region.
    pub fn build_copy_from_screen_command(&self, region: CaptureRegion) -> CommandSpec {
        let script = format!(
            "Add-Type -AssemblyName System.Drawing; \
             $bmp = New-Object System.Drawing.Bitmap({w}, {h}); \
             $g = [System.Drawing.Graphics]::FromImage($bmp); \
             $g.CopyFromScreen({x}, {y}, 0, 0, $bmp.Size); \
             $ms = New-Object System.IO.MemoryStream; \
             $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png); \
             $g.Dispose(); $bmp.Dispose(); \
             [Convert]::ToBase64String($ms.ToArray())",
            x = region.x,
            y = region.y,
            w = region.width,
            h = region.height,
        );
        self.build_powershell_command(&script)
    }

    /// Build the PowerShell `System.Windows.Automation` bounded UIA tree command for `window_id`.
    ///
    /// Transports `window_id` via Base64 decoding (immune to ASCII and Unicode quote injection)
    /// and fails closed with exit status 1 when no top-level window matches `window_id`.
    pub fn build_uia_tree_command(&self, window_id: &str) -> CommandSpec {
        let target_expr = ps_utf8_from_base64_expr(window_id);
        let script = format!(
            "Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes; \
             $maxDepth = {}; $maxNodes = {}; $script:seq = 1; \
             function Walk-Uia($el, $depth) {{ \
               if ($depth -gt $maxDepth -or $script:seq -gt $maxNodes) {{ return $null }} \
               $id = 'uia-' + ($script:seq++); \
               $cur = $el.Current; \
               $isPwd = [bool]$cur.IsPassword; \
               $kids = @(); \
               if ($depth -lt $maxDepth) {{ \
                 $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker; \
                 $child = $walker.GetFirstChild($el); \
                 while ($null -ne $child -and $script:seq -le $maxNodes) {{ \
                   $c = Walk-Uia $child ($depth + 1); if ($null -ne $c) {{ $kids += $c }}; \
                   $child = $walker.GetNextSibling($child); \
                 }} \
               }} \
               return @{{ ax_ref = $id; role = $cur.ControlType.ProgrammaticName; title = $cur.Name; \
                 value = $null; enabled = [bool]$cur.IsEnabled; focused = [bool]$cur.HasKeyboardFocus; \
                 is_secure = $isPwd; children = $kids }} \
             }} \
             $target = {target_expr}; \
             $root = [System.Windows.Automation.AutomationElement]::RootElement; \
             $wins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition); \
             $chosen = $null; \
             foreach ($w in $wins) {{ if ([string]$w.Current.NativeWindowHandle -eq $target) {{ $chosen = $w; break }} }} \
             if ($null -eq $chosen) {{ [Console]::Error.WriteLine('window not found'); exit 1 }} \
             ConvertTo-Json -Depth 16 -Compress @(Walk-Uia $chosen 0)",
            self.max_ax_depth, self.max_ax_nodes
        );
        self.build_powershell_command(&script)
    }

    /// Build the PowerShell `Start-Process` command for launching an allowlisted Windows app.
    ///
    /// Transports `request.app` and `request.args` as UTF-8 JSON via `stdin` (zero PowerShell
    /// quote interpolation and zero argv exposure).
    pub fn build_launch_app_command(
        &self,
        request: &LaunchAppRequest,
    ) -> Result<CommandSpec, DesktopError> {
        #[derive(Serialize)]
        struct LaunchPayload<'a> {
            app: &'a str,
            args: &'a [String],
        }
        request.validate()?;
        let payload = serde_json::to_vec(&LaunchPayload {
            app: &request.app,
            args: &request.args,
        })
        .map_err(|err| {
            DesktopError::Backend(format!("failed serializing launch request: {err}"))
        })?;
        let script = format!(
            "$req = {PS_READ_STDIN_UTF8} | ConvertFrom-Json; \
             $app = [string]$req.app; \
             $argList = @(); \
             if ($null -ne $req.args) {{ foreach ($a in $req.args) {{ $argList += [string]$a }} }} \
             if ($argList.Count -eq 0) {{ \
               $proc = Start-Process -FilePath $app -PassThru \
             }} else {{ \
               $proc = Start-Process -FilePath $app -ArgumentList $argList -PassThru \
             }} \
             ConvertTo-Json -Compress @{{ pid = $proc.Id }}"
        );
        Ok(self.build_powershell_command(&script).with_stdin(payload))
    }

    /// Build the scoped PowerShell `SetThreadExecutionState` [`CommandSpec`] for [`DisplayAwakeHold`].
    pub fn build_display_awake_command(
        &self,
        config: &DisplayAwakeConfig,
    ) -> Result<CommandSpec, DesktopError> {
        config.validate()?;
        let script = format!(
            "Add-Type -Name NativePower -Namespace OmsDesktop -MemberDefinition \
             '[DllImport(\"kernel32.dll\")] public static extern uint SetThreadExecutionState(uint esFlags);'; \
             [OmsDesktop.NativePower]::SetThreadExecutionState(0x80000003) | Out-Null; \
             try {{ Start-Sleep -Seconds {} }} finally {{ \
               [OmsDesktop.NativePower]::SetThreadExecutionState(0x80000000) | Out-Null \
             }}",
            config.max_duration_secs
        );
        Ok(self.build_powershell_command(&script))
    }

    /// Build the PowerShell `System.Windows.Automation` menu bar inspection command.
    ///
    /// Transports `window_id` via Base64 decoding (zero quote interpolation) and scopes
    /// `window_id == None` to the Win32 foreground top-level window rather than traversing
    /// all descendants of `AutomationElement::RootElement`.
    pub fn build_menu_bar_command(&self, window_id: Option<&str>) -> CommandSpec {
        let target_expr = match window_id {
            Some(wid) => ps_utf8_from_base64_expr(wid),
            None => "$null".to_owned(),
        };
        let script = format!(
            "Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes; \
             Add-Type -Name NativeMenuWin -Namespace OmsDesktop -MemberDefinition \
             '[DllImport(\"user32.dll\")] public static extern IntPtr GetForegroundWindow(); \
              [DllImport(\"user32.dll\")] public static extern IntPtr GetAncestor(IntPtr hWnd, uint gaFlags);'; \
             $target = {target_expr}; \
             $maxDepth = {MAX_MENU_DEPTH}; $maxItems = {MAX_MENU_ITEMS}; \
             $root = [System.Windows.Automation.AutomationElement]::RootElement; \
             $scopeRoot = $null; \
             $resolvedId = $target; \
             if ($null -ne $target -and $target -ne '') {{ \
               $wins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition); \
               foreach ($w in $wins) {{ if ([string]$w.Current.NativeWindowHandle -eq $target) {{ $scopeRoot = $w; break }} }} \
               if ($null -eq $scopeRoot) {{ [Console]::Error.WriteLine('window not found'); exit 1 }} \
             }} else {{ \
               $fg = [OmsDesktop.NativeMenuWin]::GetForegroundWindow(); \
               $fgRoot = if ($fg -ne [IntPtr]::Zero) {{ [OmsDesktop.NativeMenuWin]::GetAncestor($fg, 2) }} else {{ [IntPtr]::Zero }}; \
               if ($fgRoot -eq [IntPtr]::Zero) {{ $fgRoot = $fg }} \
               if ($fgRoot -ne [IntPtr]::Zero) {{ \
                 $resolvedId = [string]$fgRoot.ToInt64(); \
                 try {{ $scopeRoot = [System.Windows.Automation.AutomationElement]::FromHandle($fgRoot) }} catch {{ $scopeRoot = $null }} \
               }} \
             }} \
             $items = @(); \
             $appName = $null; \
             if ($null -ne $scopeRoot) {{ \
               $pidVal = [int]$scopeRoot.Current.ProcessId; \
               $proc = Get-Process -Id $pidVal -ErrorAction SilentlyContinue; \
               if ($null -ne $proc) {{ $appName = $proc.ProcessName }} \
               $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::MenuBar); \
               $bars = $scopeRoot.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond); \
               foreach ($bar in $bars) {{ \
                 $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker; \
                 $child = $walker.GetFirstChild($bar); \
                 while ($null -ne $child -and $items.Count -lt $maxItems) {{ \
                   $title = $child.Current.Name; \
                   if ($title) {{ $items += @{{ title = $title; path = @($title); enabled = [bool]$child.Current.IsEnabled; checked = $false; shortcut = $null; children = @() }} }} \
                   $child = $walker.GetNextSibling($child); \
                 }} \
                 break \
               }} \
             }} \
             ConvertTo-Json -Depth 10 -Compress @{{ app = $appName; window_id = $resolvedId; items = $items; truncated = $false }}"
        );
        self.build_powershell_command(&script)
    }

    fn select_display(&self, display_id: Option<&str>) -> Result<DesktopDisplay, DesktopError> {
        let displays = self.displays()?;
        match display_id {
            Some(id) => displays
                .into_iter()
                .find(|disp| disp.id == id)
                .ok_or_else(|| DesktopError::InvalidCoordinate {
                    message: format!("Windows display `{id}` not found"),
                }),
            None => displays
                .iter()
                .find(|disp| disp.is_primary)
                .or_else(|| displays.first())
                .cloned()
                .ok_or_else(|| DesktopError::Backend("no Windows displays reported".to_owned())),
        }
    }
}

impl<R: CommandRunner> DesktopBackend for WindowsNativeDesktopBackend<R> {
    fn displays(&self) -> Result<Vec<DesktopDisplay>, DesktopError> {
        let script = "Add-Type -AssemblyName System.Windows.Forms; \
            $screens = [System.Windows.Forms.Screen]::AllScreens | ForEach-Object { \
              $b = $_.Bounds; \
              @{ id = $_.DeviceName; name = $_.DeviceName; x = $b.X; y = $b.Y; \
                 width = $b.Width; height = $b.Height; scale = 1.0; \
                 pixel_x = [Math]::Max(0, $b.X); pixel_y = [Math]::Max(0, $b.Y); \
                 pixel_width = $b.Width; pixel_height = $b.Height; is_primary = [bool]$_.Primary } \
            }; \
            ConvertTo-Json -Compress @($screens)";
        let spec = self.build_powershell_command(script);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        let displays = parse_ps_array_or_single::<DesktopDisplay>(&out.stdout_utf8()?)?;
        if displays.is_empty() {
            return Err(DesktopError::Backend(
                "Windows Screen.AllScreens returned zero displays".to_owned(),
            ));
        }
        Ok(displays)
    }

    fn list_windows(&self) -> Result<Vec<DesktopWindow>, DesktopError> {
        let script = "Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes; \
            Add-Type -Name NativeWin -Namespace OmsDesktop -MemberDefinition \
            '[StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left; public int Top; public int Right; public int Bottom; } \
             [DllImport(\"user32.dll\")] public static extern IntPtr GetForegroundWindow(); \
             [DllImport(\"user32.dll\")] public static extern IntPtr GetAncestor(IntPtr hWnd, uint gaFlags); \
             [DllImport(\"user32.dll\")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);'; \
            $fg = [OmsDesktop.NativeWin]::GetForegroundWindow(); \
            $fgRoot = if ($fg -ne [IntPtr]::Zero) { [OmsDesktop.NativeWin]::GetAncestor($fg, 2) } else { [IntPtr]::Zero }; \
            if ($fgRoot -eq [IntPtr]::Zero) { $fgRoot = $fg } \
            $root = [System.Windows.Automation.AutomationElement]::RootElement; \
            $wins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition); \
            $out = @(); \
            foreach ($w in $wins) { \
              $cur = $w.Current; \
              $hwnd = [int64]$cur.NativeWindowHandle; \
              if ($hwnd -eq 0) { continue } \
              $rect = New-Object OmsDesktop.NativeWin+RECT; \
              $hasRect = [OmsDesktop.NativeWin]::GetWindowRect([IntPtr]$hwnd, [ref]$rect); \
              if ($hasRect -and ($rect.Right -gt $rect.Left) -and ($rect.Bottom -gt $rect.Top)) { \
                $wx = [int]$rect.Left; $wy = [int]$rect.Top; \
                $ww = [int]($rect.Right - $rect.Left); $wh = [int]($rect.Bottom - $rect.Top) \
              } else { \
                $br = $cur.BoundingRectangle; \
                if ($br.IsEmpty -or $br.Width -le 0 -or $br.Height -le 0) { continue } \
                $wx = [int][Math]::Round($br.X); $wy = [int][Math]::Round($br.Y); \
                $ww = [int][Math]::Max(1, [Math]::Round($br.Width)); $wh = [int][Math]::Max(1, [Math]::Round($br.Height)) \
              } \
              $pidVal = [int]$cur.ProcessId; \
              $proc = Get-Process -Id $pidVal -ErrorAction SilentlyContinue; \
              $appName = if ($null -ne $proc) { $proc.ProcessName } else { 'unknown' }; \
              $isFocused = ($fg -ne [IntPtr]::Zero -and ($hwnd -eq $fg.ToInt64() -or $hwnd -eq $fgRoot.ToInt64())) -or [bool]$cur.HasKeyboardFocus; \
              $out += @{ id = [string]$hwnd; title = [string]$cur.Name; app = $appName; \
                pid = $pidVal; x = $wx; y = $wy; width = $ww; height = $wh; focused = [bool]$isFocused } \
            } \
            ConvertTo-Json -Compress @($out)";
        let spec = self.build_powershell_command(script);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        parse_ps_array_or_single::<DesktopWindow>(&out.stdout_utf8()?)
    }

    fn front_app(&self) -> Result<Option<FrontApp>, DesktopError> {
        let windows = self.list_windows()?;
        Ok(windows
            .into_iter()
            .find(|win| win.focused)
            .map(|win| FrontApp {
                app: win.app,
                pid: win.pid,
                window_id: Some(win.id),
                title: Some(win.title),
            }))
    }

    fn feature_caps(&self) -> Result<FeatureCaps, DesktopError> {
        let displays = self.displays().unwrap_or_default();
        let primary_scale = displays.first().map_or(1.0, |disp| disp.scale);
        let secure_active = self.secure_input_active();
        Ok(FeatureCaps {
            backend: "windows-native".to_owned(),
            display_server: Some("win32-uia".to_owned()),
            capture: true,
            input: true,
            ax: true,
            background_window_input: false,
            takeover: false,
            canvas: false,
            overlay: false,
            raw_window_feed: true,
            raw_display_feed: true,
            gestures: !secure_active,
            ax_delta: true,
            rich_paste: true,
            paste_formats: vec!["text/plain".to_owned()],
            viewer: false,
            system_audio: false,
            agent_cursor: false,
            secure_input: secure_active,
            secure_input_app: None,
            display_count: u32::try_from(displays.len()).unwrap_or(1),
            dpi_scale: primary_scale,
            screen_state: ScreenState::default(),
        })
    }

    fn secure_input_active(&self) -> bool {
        let script = "Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes; \
            Add-Type -Name NativeDesktopSec -Namespace OmsDesktop -MemberDefinition \
            '[DllImport(\"user32.dll\", SetLastError = true)] public static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess); \
             [DllImport(\"user32.dll\", SetLastError = true)] public static extern bool CloseDesktop(IntPtr hDesktop);'; \
            $secure = $false; \
            $desk = [OmsDesktop.NativeDesktopSec]::OpenInputDesktop(0, $false, 0x0001); \
            if ($desk -eq [IntPtr]::Zero) { $secure = $true } else { [OmsDesktop.NativeDesktopSec]::CloseDesktop($desk) | Out-Null } \
            if (-not $secure) { \
              try { \
                $el = [System.Windows.Automation.AutomationElement]::FocusedElement; \
                if ($null -ne $el -and [bool]$el.Current.IsPassword) { $secure = $true } \
              } catch { $secure = $true } \
            } \
            ConvertTo-Json -Compress @{ secure = [bool]$secure }";
        let spec = self.build_powershell_command(script);
        let Ok(out) = self.runner.run(&spec) else {
            return true;
        };
        if out.exit_code != 0 {
            return true;
        }
        let Ok(text) = out.stdout_utf8() else {
            return true;
        };
        parse_windows_secure_input_probe(&text)
    }

    fn ax_tree(&self, window_id: &str) -> Result<Vec<AxNode>, DesktopError> {
        let spec = self.build_uia_tree_command(window_id);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        parse_windows_uia_json(&out.stdout_utf8()?, self.max_ax_depth, self.max_ax_nodes)
    }

    fn capture_raw_frame(
        &self,
        display_id: Option<&str>,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError> {
        let display = self.select_display(display_id)?;
        let region = CaptureRegion {
            x: display.x,
            y: display.y,
            width: display.pixel_width,
            height: display.pixel_height,
        };
        let spec = self.build_copy_from_screen_command(region);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        let png = decode_base64_png_stdout(&out.stdout_utf8()?)?;
        let frame = decode_png_to_rgba(&png)?;
        Ok((display, frame))
    }

    fn capture_region_raw(
        &self,
        display_id: Option<&str>,
        region: CaptureRegion,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError> {
        let display = self.select_display(display_id)?;
        region.validate_within_display(&display)?;
        let spec = self.build_copy_from_screen_command(region);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        let png = decode_base64_png_stdout(&out.stdout_utf8()?)?;
        let frame = decode_png_to_rgba(&png)?;
        Ok((display, frame))
    }

    fn dispatch_gesture(
        &mut self,
        _window_id: Option<&str>,
        gesture: &GestureSpec,
        mapped_start: DisplayMappedPoint,
        mapped_end: Option<DisplayMappedPoint>,
    ) -> Result<(), DesktopError> {
        let script = build_windows_gesture_ps(gesture, mapped_start, mapped_end);
        let spec = self.build_powershell_command(&script);
        self.runner.run(&spec)?.ensure_success(&spec.program)
    }

    fn dispatch_keychord(
        &mut self,
        _window_id: Option<&str>,
        chord: &ParsedKeychord,
    ) -> Result<(), DesktopError> {
        let send_keys = format_windows_sendkeys_chord(chord)?;
        let keys_expr = ps_utf8_from_base64_expr(&send_keys);
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             $keys = {keys_expr}; \
             [System.Windows.Forms.SendKeys]::SendWait($keys)"
        );
        let spec = self.build_powershell_command(&script);
        self.runner.run(&spec)?.ensure_success(&spec.program)
    }

    fn dispatch_type_text(
        &mut self,
        _window_id: Option<&str>,
        text: &str,
    ) -> Result<(), DesktopError> {
        let escaped_keys = escape_sendkeys_literal(text);
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             $keys = {PS_READ_STDIN_UTF8}; \
             if ($keys.Length -gt 0) {{ [System.Windows.Forms.SendKeys]::SendWait($keys) }}"
        );
        let spec = self
            .build_powershell_command(&script)
            .with_stdin(escaped_keys.into_bytes());
        self.runner.run(&spec)?.ensure_success(&spec.program)
    }

    fn dispatch_paste(&mut self, _window_id: Option<&str>, text: &str) -> Result<(), DesktopError> {
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             $clip = {PS_READ_STDIN_UTF8}; \
             Set-Clipboard -Value $clip; \
             [System.Windows.Forms.SendKeys]::SendWait('^v')"
        );
        let spec = self
            .build_powershell_command(&script)
            .with_stdin(text.as_bytes().to_vec());
        self.runner.run(&spec)?.ensure_success(&spec.program)
    }

    fn perform_ax_action(
        &mut self,
        window_id: &str,
        ax_ref: &str,
        action: &str,
        payload: Option<&str>,
    ) -> Result<(), DesktopError> {
        #[derive(Serialize)]
        struct UiaActionPayload<'a> {
            window_id: &'a str,
            ax_ref: &'a str,
            action: &'a str,
            payload: &'a str,
            send_keys_payload: String,
        }
        let normalized_action = action.trim();
        if !matches!(normalized_action, "press" | "click" | "set_value" | "type") {
            return Err(DesktopError::Backend(format!(
                "unsupported Windows UIA action `{action}`"
            )));
        }
        let raw_payload = match normalized_action {
            "set_value" | "type" => payload.ok_or_else(|| {
                DesktopError::Backend(format!(
                    "Windows UIA action `{normalized_action}` requires a payload"
                ))
            })?,
            _ => payload.unwrap_or(""),
        };
        let stdin_bytes = serde_json::to_vec(&UiaActionPayload {
            window_id,
            ax_ref,
            action: normalized_action,
            payload: raw_payload,
            send_keys_payload: escape_sendkeys_literal(raw_payload),
        })
        .map_err(|err| DesktopError::Backend(format!("failed serializing UIA action: {err}")))?;

        let script = format!(
            "Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms; \
             $req = {PS_READ_STDIN_UTF8} | ConvertFrom-Json; \
             $maxDepth = {}; $maxNodes = {}; $script:seq = 1; $script:found = $null; \
             function Find-Uia($el, $depth, $wanted) {{ \
               if ($null -ne $script:found -or $depth -gt $maxDepth -or $script:seq -gt $maxNodes) {{ return }} \
               $id = 'uia-' + ($script:seq++); \
               if ($id -eq $wanted) {{ $script:found = $el; return }} \
               if ($depth -lt $maxDepth) {{ \
                 $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker; \
                 $child = $walker.GetFirstChild($el); \
                 while ($null -ne $child -and $script:seq -le $maxNodes -and $null -eq $script:found) {{ \
                   Find-Uia $child ($depth + 1) $wanted; \
                   $child = $walker.GetNextSibling($child); \
                 }} \
               }} \
             }} \
             $root = [System.Windows.Automation.AutomationElement]::RootElement; \
             $wins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition); \
             $chosen = $null; \
             foreach ($w in $wins) {{ if ([string]$w.Current.NativeWindowHandle -eq [string]$req.window_id) {{ $chosen = $w; break }} }} \
             if ($null -eq $chosen) {{ [Console]::Error.WriteLine('window not found'); exit 1 }} \
             Find-Uia $chosen 0 ([string]$req.ax_ref); \
             if ($null -eq $script:found) {{ [Console]::Error.WriteLine('UIA element not found'); exit 1 }} \
             if ([bool]$script:found.Current.IsPassword) {{ [Console]::Error.WriteLine('refusing action on password field'); exit 1 }} \
             $pat = $null; \
             switch ([string]$req.action) {{ \
               {{ $_ -eq 'press' -or $_ -eq 'click' }} {{ \
                 if ($script:found.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$pat)) {{ $pat.Invoke() }} \
                 elseif ($script:found.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$pat)) {{ $pat.Toggle() }} \
                 elseif ($script:found.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$pat)) {{ $pat.Select() }} \
                 else {{ [Console]::Error.WriteLine('UIA element supports no Invoke/Toggle/SelectionItem pattern'); exit 1 }} \
               }} \
               'set_value' {{ \
                 if ($script:found.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$pat)) {{ $pat.SetValue([string]$req.payload) }} \
                 else {{ [Console]::Error.WriteLine('UIA element does not support ValuePattern'); exit 1 }} \
               }} \
               'type' {{ \
                 $script:found.SetFocus(); \
                 $keys = [string]$req.send_keys_payload; \
                 if ($keys.Length -gt 0) {{ [System.Windows.Forms.SendKeys]::SendWait($keys) }} \
               }} \
               default {{ [Console]::Error.WriteLine('unsupported UIA action'); exit 1 }} \
             }}",
            self.max_ax_depth, self.max_ax_nodes
        );
        let spec = self
            .build_powershell_command(&script)
            .with_stdin(stdin_bytes);
        self.runner.run(&spec)?.ensure_success(&spec.program)
    }

    fn list_apps(&self) -> Result<Vec<DesktopApp>, DesktopError> {
        let script = "Get-Process | Where-Object { $_.MainWindowHandle -ne 0 } | ForEach-Object { \
            @{ id = $_.ProcessName; name = if ($_.MainWindowTitle) { $_.MainWindowTitle } else { $_.ProcessName }; \
               executable = $_.Path; running = $true; pid = [int]$_.Id } \
            } | ConvertTo-Json -Compress";
        let spec = self.build_powershell_command(script);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        let mut apps = parse_ps_array_or_single::<DesktopApp>(&out.stdout_utf8()?)?;
        apps.truncate(MAX_APP_LIST_ENTRIES);
        Ok(apps)
    }

    fn launch_app(&mut self, request: &LaunchAppRequest) -> Result<LaunchedApp, DesktopError> {
        #[derive(Deserialize)]
        struct LaunchPid {
            #[serde(default)]
            pid: Option<u32>,
        }
        let spec = self.build_launch_app_command(request)?;
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        let pid = serde_json::from_str::<LaunchPid>(out.stdout_utf8()?.trim())
            .ok()
            .and_then(|parsed| parsed.pid);
        Ok(LaunchedApp {
            app: request.app.clone(),
            resolved_id: request.app.clone(),
            pid,
            backend: "windows-native".to_owned(),
        })
    }

    fn inspect_menu_bar(&self, window_id: Option<&str>) -> Result<MenuBarSnapshot, DesktopError> {
        let spec = self.build_menu_bar_command(window_id);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        parse_windows_menu_bar_json(&out.stdout_utf8()?)
    }

    fn acquire_display_awake_hold(
        &self,
        config: &DisplayAwakeConfig,
    ) -> Result<DisplayAwakeHold, DesktopError> {
        let spec = self.build_display_awake_command(config)?;
        let child = self.runner.spawn_scoped(&spec)?;
        let seq = self.next_hold_seq.fetch_add(1, Ordering::Relaxed);
        Ok(DisplayAwakeHold::new(
            format!("windows-execstate-{seq}"),
            "windows-native",
            config,
            Box::new(ScopedProcessDisplayAwakeLease::new(child)),
        ))
    }
}
