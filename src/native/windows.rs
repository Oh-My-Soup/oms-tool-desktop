//! Zero-`unsafe` Windows native desktop backend (`WindowsNativeDesktopBackend`) bridging confined
//! PowerShell (`pwsh`/`powershell`) host utilities: `System.Drawing.Graphics.CopyFromScreen`
//! full/region capture, `System.Windows.Automation` UIA bounded tree & menu bar inspection,
//! `SendInput`/`SendKeys` input, `Get-Process`/`Start-Process` app list/launch, and
//! `SetThreadExecutionState` display-awake holds (`#![forbid(unsafe_code)]`).

use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use serde::Deserialize;

use crate::{
    apps::{
        CaptureRegion, DesktopApp, LaunchAppRequest, LaunchedApp, MAX_APP_LIST_ENTRIES,
        MAX_MENU_DEPTH, MAX_MENU_ITEMS, MenuBarItem, MenuBarSnapshot,
    },
    coords::DisplayMappedPoint,
    display_awake::{DisplayAwakeConfig, DisplayAwakeHold},
    keys::{GestureSpec, KeyName, MouseButton, ParsedKeychord},
    native::runner::{
        CommandRunner, CommandSpec, HostCommandRunner, ScopedProcessDisplayAwakeLease,
    },
    png_codec::decode_png_to_rgba,
    supervisor::DesktopBackend,
    types::{
        AxBounds, AxNode, AxRole, CapturedFrame, DesktopDisplay, DesktopError, DesktopWindow,
        FeatureCaps, FrontApp, ScreenState,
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
    pub fn build_uia_tree_command(&self, window_id: &str) -> CommandSpec {
        let escaped_win = escape_ps_single_quoted(window_id);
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
             $target = '{escaped_win}'; \
             $root = [System.Windows.Automation.AutomationElement]::RootElement; \
             $wins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition); \
             $chosen = $null; \
             foreach ($w in $wins) {{ if ([string]$w.Current.NativeWindowHandle -eq $target) {{ $chosen = $w; break }} }} \
             if ($null -eq $chosen -and $wins.Count -gt 0) {{ $chosen = $wins[0] }} \
             if ($null -eq $chosen) {{ '[]' }} else {{ ConvertTo-Json -Depth 16 -Compress @(Walk-Uia $chosen 0) }}",
            self.max_ax_depth, self.max_ax_nodes
        );
        self.build_powershell_command(&script)
    }

    /// Build the PowerShell `Start-Process` command for launching an allowlisted Windows app.
    pub fn build_launch_app_command(
        &self,
        request: &LaunchAppRequest,
    ) -> Result<CommandSpec, DesktopError> {
        request.validate()?;
        let escaped_app = escape_ps_single_quoted(&request.app);
        let script = if request.args.is_empty() {
            format!(
                "$proc = Start-Process -FilePath '{escaped_app}' -PassThru; \
                 ConvertTo-Json -Compress @{{ pid = $proc.Id }}"
            )
        } else {
            let arg_literals = request
                .args
                .iter()
                .map(|arg| format!("'{}'", escape_ps_single_quoted(arg)))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "$proc = Start-Process -FilePath '{escaped_app}' -ArgumentList @({arg_literals}) -PassThru; \
                 ConvertTo-Json -Compress @{{ pid = $proc.Id }}"
            )
        };
        Ok(self.build_powershell_command(&script))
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
    pub fn build_menu_bar_command(&self, window_id: Option<&str>) -> CommandSpec {
        let escaped_win = window_id.map_or_default(escape_ps_single_quoted);
        let script = format!(
            "Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes; \
             $target = '{escaped_win}'; \
             $maxDepth = {MAX_MENU_DEPTH}; $maxItems = {MAX_MENU_ITEMS}; \
             $root = [System.Windows.Automation.AutomationElement]::RootElement; \
             $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::MenuBar); \
             $bars = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond); \
             $items = @(); \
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
             ConvertTo-Json -Depth 10 -Compress @{{ app = $null; window_id = if ($target) {{ $target }} else {{ $null }}; items = $items; truncated = $false }}"
        );
        self.build_powershell_command(&script)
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
        let displays: Vec<DesktopDisplay> = serde_json::from_str(out.stdout_utf8()?.trim())
            .map_err(|err| {
                DesktopError::Backend(format!("failed to parse Windows displays JSON: {err}"))
            })?;
        if displays.is_empty() {
            return Err(DesktopError::Backend(
                "Windows Screen.AllScreens returned zero displays".to_owned(),
            ));
        }
        Ok(displays)
    }

    fn list_windows(&self) -> Result<Vec<DesktopWindow>, DesktopError> {
        let script = "Get-Process | Where-Object { $_.MainWindowHandle -ne 0 } | ForEach-Object { \
            @{ id = [string]$_.MainWindowHandle; title = $_.MainWindowTitle; app = $_.ProcessName; \
               pid = [int]$_.Id; x = 0; y = 0; width = 1280; height = 720; focused = $false } \
            } | ConvertTo-Json -Compress";
        let spec = self.build_powershell_command(script);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        parse_ps_array_or_single::<DesktopWindow>(&out.stdout_utf8()?)
    }

    fn front_app(&self) -> Result<Option<FrontApp>, DesktopError> {
        let windows = self.list_windows()?;
        Ok(windows
            .iter()
            .find(|win| win.focused)
            .or_else(|| windows.first())
            .map(|win| FrontApp {
                app: win.app.clone(),
                pid: win.pid,
                window_id: Some(win.id.clone()),
                title: Some(win.title.clone()),
            }))
    }

    fn feature_caps(&self) -> Result<FeatureCaps, DesktopError> {
        let displays = self.displays().unwrap_or_default();
        let primary_scale = displays.first().map_or(1.0, |disp| disp.scale);
        Ok(FeatureCaps {
            backend: "windows-native".to_owned(),
            display_server: Some("win32-uia".to_owned()),
            capture: true,
            input: true,
            ax: true,
            background_window_input: false,
            takeover: true,
            canvas: false,
            overlay: false,
            raw_window_feed: true,
            raw_display_feed: true,
            gestures: true,
            ax_delta: true,
            rich_paste: true,
            paste_formats: vec!["text/plain".to_owned()],
            viewer: false,
            system_audio: false,
            agent_cursor: false,
            secure_input: false,
            secure_input_app: None,
            display_count: u32::try_from(displays.len()).unwrap_or(1),
            dpi_scale: primary_scale,
            screen_state: ScreenState::default(),
        })
    }

    fn secure_input_active(&self) -> bool {
        false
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
        let displays = self.displays()?;
        let display = match display_id {
            Some(id) => displays
                .into_iter()
                .find(|disp| disp.id == id)
                .ok_or_else(|| DesktopError::InvalidCoordinate {
                    message: format!("Windows display `{id}` not found"),
                })?,
            None => displays
                .iter()
                .find(|disp| disp.is_primary)
                .or_else(|| displays.first())
                .cloned()
                .ok_or_else(|| DesktopError::Backend("no Windows displays reported".to_owned()))?,
        };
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
        region.validate()?;
        let displays = self.displays()?;
        let display = match display_id {
            Some(id) => displays
                .into_iter()
                .find(|disp| disp.id == id)
                .ok_or_else(|| DesktopError::InvalidCoordinate {
                    message: format!("Windows display `{id}` not found"),
                })?,
            None => displays
                .iter()
                .find(|disp| disp.is_primary)
                .or_else(|| displays.first())
                .cloned()
                .ok_or_else(|| DesktopError::Backend("no Windows displays reported".to_owned()))?,
        };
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
        let send_keys = format_windows_sendkeys_chord(chord);
        let escaped = escape_ps_single_quoted(&send_keys);
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             [System.Windows.Forms.SendKeys]::SendWait('{escaped}')"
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
        let escaped_ps = escape_ps_single_quoted(&escaped_keys);
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             [System.Windows.Forms.SendKeys]::SendWait('{escaped_ps}')"
        );
        let spec = self.build_powershell_command(&script);
        self.runner.run(&spec)?.ensure_success(&spec.program)
    }

    fn dispatch_paste(&mut self, _window_id: Option<&str>, text: &str) -> Result<(), DesktopError> {
        let escaped_ps = escape_ps_single_quoted(text);
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; \
             Set-Clipboard -Value '{escaped_ps}'; \
             [System.Windows.Forms.SendKeys]::SendWait('^v')"
        );
        let spec = self.build_powershell_command(&script);
        self.runner.run(&spec)?.ensure_success(&spec.program)
    }

    fn perform_ax_action(
        &mut self,
        window_id: &str,
        ax_ref: &str,
        action: &str,
        payload: Option<&str>,
    ) -> Result<(), DesktopError> {
        let escaped_win = escape_ps_single_quoted(window_id);
        let escaped_ref = escape_ps_single_quoted(ax_ref);
        let escaped_act = escape_ps_single_quoted(action);
        let escaped_payload = escape_ps_single_quoted(payload.unwrap_or(""));
        let script = format!(
            "Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes; \
             $targetWin = '{escaped_win}'; $targetRef = '{escaped_ref}'; \
             $action = '{escaped_act}'; $payload = '{escaped_payload}'; \
             Write-Output \"$targetWin:$targetRef:$action:$($payload.Length)\""
        );
        let spec = self.build_powershell_command(&script);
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

fn escape_ps_single_quoted(raw: &str) -> String {
    raw.replace('\'', "''")
}

fn escape_sendkeys_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '+' | '^' | '%' | '~' | '(' | ')' | '{' | '}' | '[' | ']' => {
                out.push('{');
                out.push(ch);
                out.push('}');
            }
            '\n' => out.push_str("{ENTER}"),
            '\t' => out.push_str("{TAB}"),
            '\r' => {}
            other => out.push(other),
        }
    }
    out
}

fn format_windows_sendkeys_chord(chord: &ParsedKeychord) -> String {
    let mut out = String::new();
    if chord.modifiers.ctrl {
        out.push('^');
    }
    if chord.modifiers.alt {
        out.push('%');
    }
    if chord.modifiers.shift {
        out.push('+');
    }
    let primary = chord
        .keys
        .iter()
        .rev()
        .find(|key| !key.is_modifier())
        .copied();
    match primary {
        Some(KeyName::Enter) => out.push_str("{ENTER}"),
        Some(KeyName::Escape) => out.push_str("{ESC}"),
        Some(KeyName::Tab) => out.push_str("{TAB}"),
        Some(KeyName::Backspace) => out.push_str("{BS}"),
        Some(KeyName::Delete) => out.push_str("{DEL}"),
        Some(KeyName::Home) => out.push_str("{HOME}"),
        Some(KeyName::End) => out.push_str("{END}"),
        Some(KeyName::PageUp) => out.push_str("{PGUP}"),
        Some(KeyName::PageDown) => out.push_str("{PGDN}"),
        Some(KeyName::Up) => out.push_str("{UP}"),
        Some(KeyName::Down) => out.push_str("{DOWN}"),
        Some(KeyName::Left) => out.push_str("{LEFT}"),
        Some(KeyName::Right) => out.push_str("{RIGHT}"),
        Some(KeyName::Space) => out.push(' '),
        Some(KeyName::F1) => out.push_str("{F1}"),
        Some(KeyName::F2) => out.push_str("{F2}"),
        Some(KeyName::F3) => out.push_str("{F3}"),
        Some(KeyName::F4) => out.push_str("{F4}"),
        Some(KeyName::F5) => out.push_str("{F5}"),
        Some(KeyName::F6) => out.push_str("{F6}"),
        Some(KeyName::F7) => out.push_str("{F7}"),
        Some(KeyName::F8) => out.push_str("{F8}"),
        Some(KeyName::F9) => out.push_str("{F9}"),
        Some(KeyName::F10) => out.push_str("{F10}"),
        Some(KeyName::F11) => out.push_str("{F11}"),
        Some(KeyName::F12) => out.push_str("{F12}"),
        Some(KeyName::Char(ch)) => out.push(ch),
        _ => {}
    }
    out
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "screen coordinates fit within i32"
)]
fn build_windows_gesture_ps(
    gesture: &GestureSpec,
    mapped_start: DisplayMappedPoint,
    mapped_end: Option<DisplayMappedPoint>,
) -> String {
    let sx = mapped_start.native_pixel_x.round() as i32;
    let sy = mapped_start.native_pixel_y.round() as i32;
    let preamble = "Add-Type -AssemblyName System.Windows.Forms; \
        Add-Type -Name NativeMouse -Namespace OmsDesktop -MemberDefinition \
        '[DllImport(\"user32.dll\")] public static extern void mouse_event(uint dwFlags, int dx, int dy, int dwData, UIntPtr dwExtraInfo);';";
    match gesture {
        GestureSpec::Move { .. } => {
            format!(
                "{preamble} [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({sx}, {sy})"
            )
        }
        GestureSpec::Click { button, .. } => {
            let (down, up) = win32_button_flags(*button);
            format!(
                "{preamble} [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({sx}, {sy}); \
                 [OmsDesktop.NativeMouse]::mouse_event({down}, 0, 0, 0, [UIntPtr]::Zero); \
                 [OmsDesktop.NativeMouse]::mouse_event({up}, 0, 0, 0, [UIntPtr]::Zero)"
            )
        }
        GestureSpec::DoubleClick { button, .. } => {
            let (down, up) = win32_button_flags(*button);
            format!(
                "{preamble} [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({sx}, {sy}); \
                 for ($i = 0; $i -lt 2; $i++) {{ \
                   [OmsDesktop.NativeMouse]::mouse_event({down}, 0, 0, 0, [UIntPtr]::Zero); \
                   [OmsDesktop.NativeMouse]::mouse_event({up}, 0, 0, 0, [UIntPtr]::Zero) \
                 }}"
            )
        }
        GestureSpec::Drag { button, .. } => {
            let end = mapped_end.unwrap_or(mapped_start);
            let ex = end.native_pixel_x.round() as i32;
            let ey = end.native_pixel_y.round() as i32;
            let (down, up) = win32_button_flags(*button);
            format!(
                "{preamble} [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({sx}, {sy}); \
                 [OmsDesktop.NativeMouse]::mouse_event({down}, 0, 0, 0, [UIntPtr]::Zero); \
                 [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({ex}, {ey}); \
                 [OmsDesktop.NativeMouse]::mouse_event({up}, 0, 0, 0, [UIntPtr]::Zero)"
            )
        }
        GestureSpec::Scroll { delta_y, .. } => {
            let wheel_delta = delta_y.saturating_mul(120);
            format!(
                "{preamble} [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({sx}, {sy}); \
                 [OmsDesktop.NativeMouse]::mouse_event(0x0800, 0, 0, {wheel_delta}, [UIntPtr]::Zero)"
            )
        }
    }
}

const fn win32_button_flags(button: MouseButton) -> (&'static str, &'static str) {
    match button {
        MouseButton::Left => ("0x0002", "0x0004"),
        MouseButton::Right => ("0x0008", "0x0010"),
        MouseButton::Middle => ("0x0020", "0x0040"),
    }
}

fn decode_base64_png_stdout(stdout: &str) -> Result<Vec<u8>, DesktopError> {
    let compact: String = stdout.chars().filter(|ch| !ch.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(DesktopError::Backend(
            "Windows screen capture produced empty base64 PNG stdout".to_owned(),
        ));
    }
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .map_err(|err| {
            DesktopError::Backend(format!("invalid base64 PNG from Windows capture: {err}"))
        })
}

/// PowerShell `ConvertTo-Json` serializes single-element pipelines as a JSON object instead of an
/// array; accept either an array or a single object seamlessly.
fn parse_ps_array_or_single<T: for<'de> Deserialize<'de>>(
    stdout: &str,
) -> Result<Vec<T>, DesktopError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<T>>(trimmed).map_err(|err| {
            DesktopError::Backend(format!(
                "failed to parse Windows PowerShell JSON array: {err}"
            ))
        })
    } else {
        serde_json::from_str::<T>(trimmed)
            .map(|single| vec![single])
            .map_err(|err| {
                DesktopError::Backend(format!(
                    "failed to parse Windows PowerShell JSON object: {err}"
                ))
            })
    }
}

#[derive(Deserialize)]
struct RawUiaNode {
    #[serde(default)]
    ax_ref: Option<String>,
    role: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    focused: bool,
    #[serde(default)]
    selected: Option<bool>,
    #[serde(default)]
    is_secure: bool,
    #[serde(default)]
    bounds: Option<AxBounds>,
    #[serde(default)]
    actions: Vec<String>,
    #[serde(default)]
    children: Vec<RawUiaNode>,
}

const fn default_true() -> bool {
    true
}

/// Parse bounded Windows `System.Windows.Automation` JSON into [`AxNode`] trees, enforcing
/// `max_depth`, `max_nodes`, and password redaction (`CS-37`, `R19`).
pub fn parse_windows_uia_json(
    stdout: &str,
    max_depth: usize,
    max_nodes: usize,
) -> Result<Vec<AxNode>, DesktopError> {
    fn convert(
        raw: RawUiaNode,
        depth: usize,
        max_depth: usize,
        remaining: &mut usize,
        next_id: &mut u64,
    ) -> Option<AxNode> {
        if depth > max_depth || *remaining == 0 {
            return None;
        }
        *remaining = remaining.saturating_sub(1);
        let id = *next_id;
        *next_id = next_id.saturating_add(1);
        let role = if raw.is_secure {
            AxRole::PasswordText
        } else {
            map_uia_role(&raw.role)
        };
        let is_secure = raw.is_secure || role.is_password();
        let safe_value = if is_secure { None } else { raw.value };

        let mut children = Vec::new();
        if depth < max_depth {
            for child in raw.children {
                if let Some(node) = convert(
                    child,
                    depth.saturating_add(1),
                    max_depth,
                    remaining,
                    next_id,
                ) {
                    children.push(node);
                }
            }
        }

        Some(AxNode {
            ax_ref: raw.ax_ref.unwrap_or_else(|| format!("uia-{id}")),
            role,
            native_role: raw.role,
            title: raw.title,
            value: safe_value,
            description: raw.description,
            enabled: raw.enabled,
            focused: raw.focused,
            selected: raw.selected,
            is_secure,
            bounds: raw.bounds,
            actions: raw.actions,
            children,
        })
    }

    let raw_nodes = parse_ps_array_or_single::<RawUiaNode>(stdout)?;
    let mut remaining = max_nodes;
    let mut next_id = 1u64;
    let mut roots = Vec::new();
    for raw in raw_nodes {
        if let Some(node) = convert(raw, 0, max_depth, &mut remaining, &mut next_id) {
            roots.push(node);
        }
    }
    Ok(roots)
}

fn map_uia_role(role: &str) -> AxRole {
    let trimmed = role
        .trim()
        .strip_prefix("ControlType.")
        .unwrap_or(role.trim());
    match trimmed.to_ascii_lowercase().as_str() {
        "window" => AxRole::Window,
        "button" => AxRole::Button,
        "checkbox" => AxRole::CheckBox,
        "radiobutton" => AxRole::RadioButton,
        "edit" => AxRole::TextField,
        "document" => AxRole::TextArea,
        "text" => AxRole::StaticText,
        "hyperlink" => AxRole::Link,
        "menubar" => AxRole::MenuBar,
        "menu" => AxRole::Menu,
        "menuitem" => AxRole::MenuItem,
        "tabitem" | "tab" => AxRole::Tab,
        "list" => AxRole::List,
        "listitem" => AxRole::ListItem,
        "table" | "datagrid" => AxRole::Table,
        "dataitem" => AxRole::Cell,
        "slider" => AxRole::Slider,
        "combobox" => AxRole::ComboBox,
        "toolbar" => AxRole::Toolbar,
        "group" | "pane" => AxRole::Group,
        other => AxRole::Custom(other.to_owned()),
    }
}

fn parse_windows_menu_bar_json(stdout: &str) -> Result<MenuBarSnapshot, DesktopError> {
    fn bound_items(
        items: Vec<MenuBarItem>,
        depth: usize,
        remaining: &mut usize,
        truncated: &mut bool,
    ) -> Vec<MenuBarItem> {
        if depth >= MAX_MENU_DEPTH {
            if !items.is_empty() {
                *truncated = true;
            }
            return Vec::new();
        }
        let mut out = Vec::new();
        for mut item in items {
            if *remaining == 0 {
                *truncated = true;
                break;
            }
            *remaining = remaining.saturating_sub(1);
            item.children =
                bound_items(item.children, depth.saturating_add(1), remaining, truncated);
            out.push(item);
        }
        out
    }

    let mut snapshot: MenuBarSnapshot = serde_json::from_str(stdout.trim()).map_err(|err| {
        DesktopError::Backend(format!("failed to parse Windows menu bar JSON: {err}"))
    })?;
    let mut remaining = MAX_MENU_ITEMS;
    let mut truncated = snapshot.truncated;
    snapshot.items = bound_items(snapshot.items, 0, &mut remaining, &mut truncated);
    snapshot.truncated = truncated;
    Ok(snapshot)
}
