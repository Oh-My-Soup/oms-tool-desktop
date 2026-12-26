//! Zero-`unsafe` macOS native desktop backend (`MacOsNativeDesktopBackend`) bridging confined
//! macOS host utilities: `screencapture` full/region/window capture, `osascript` (JXA/AppleScript)
//! input over `stdin`, cross-process AX UI tree, actions & OS menu bar inspection,
//! `lsappinfo`/`open -a` app list/launch, fail-closed `ioreg` secure-input detection, and
//! `caffeinate` display-awake holds (`#![forbid(unsafe_code)]`).

use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

use crate::{
    apps::{
        CaptureRegion, DesktopApp, LaunchAppRequest, LaunchedApp, MAX_MENU_DEPTH, MAX_MENU_ITEMS,
        MenuBarSnapshot,
    },
    coords::DisplayMappedPoint,
    display_awake::{DisplayAwakeConfig, DisplayAwakeHold},
    keys::{GestureSpec, KeychordPolicy, ParsedKeychord, parse_and_validate_keychord},
    native::{
        macos_parse::{
            build_macos_gesture_jxa, build_macos_keychord_applescript, parse_lsappinfo_list,
            parse_macos_ax_json, parse_macos_menu_bar_json,
        },
        runner::{CommandRunner, CommandSpec, HostCommandRunner, ScopedProcessDisplayAwakeLease},
    },
    png_codec::{crop_display_frame_to_region, decode_png_to_rgba},
    supervisor::{DesktopBackend, intersect_window_with_display},
    types::{
        AxNode, CapturedFrame, DesktopDisplay, DesktopError, DesktopWindow, DisplaySelector,
        FeatureCaps, FrontApp, ScreenState,
    },
};

/// Default bounded macOS AX traversal depth (`CS-37`).
pub const DEFAULT_MACOS_AX_MAX_DEPTH: usize = 12;

/// Maximum bounded macOS AX node count parsed per window (`CS-37`).
pub const DEFAULT_MACOS_AX_MAX_NODES: usize = 1024;

/// Discovered macOS desktop host utilities probed by [`MacOsNativeDesktopBackend::detect_with_runner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsToolChain {
    pub screencapture_path: String,
    pub osascript_path: String,
    pub lsappinfo_path: Option<String>,
    pub open_path: Option<String>,
    pub caffeinate_path: Option<String>,
    pub pbcopy_path: Option<String>,
    pub ioreg_path: Option<String>,
}

/// Pure-Rust zero-`unsafe` macOS native desktop backend operating through confined host utilities.
#[derive(Debug)]
pub struct MacOsNativeDesktopBackend<R: CommandRunner = HostCommandRunner> {
    runner: R,
    toolchain: MacOsToolChain,
    max_ax_depth: usize,
    max_ax_nodes: usize,
    next_hold_seq: AtomicU64,
}

impl MacOsNativeDesktopBackend<HostCommandRunner> {
    /// Detect required macOS host utilities (`screencapture`, `osascript`) on the current host,
    /// failing closed with a clear diagnostic if any required utility is missing.
    pub fn detect() -> Result<Self, DesktopError> {
        Self::detect_with_runner(HostCommandRunner::new())
    }
}

impl<R: CommandRunner> MacOsNativeDesktopBackend<R> {
    /// Detect macOS host utilities through a custom [`CommandRunner`].
    pub fn detect_with_runner(runner: R) -> Result<Self, DesktopError> {
        let mut missing = Vec::new();
        let screencapture_path = runner.which("screencapture");
        if screencapture_path.is_none() {
            missing.push("`screencapture`");
        }
        let osascript_path = runner.which("osascript");
        if osascript_path.is_none() {
            missing.push("`osascript`");
        }
        if !missing.is_empty() {
            return Err(DesktopError::Backend(format!(
                "macOS native desktop backend unavailable; missing required host utilities: {}",
                missing.join(", ")
            )));
        }
        let screencapture_path = screencapture_path
            .ok_or_else(|| DesktopError::Backend("missing `screencapture`".to_owned()))?;
        let osascript_path = osascript_path
            .ok_or_else(|| DesktopError::Backend("missing `osascript`".to_owned()))?;

        Ok(Self {
            toolchain: MacOsToolChain {
                screencapture_path,
                osascript_path,
                lsappinfo_path: runner.which("lsappinfo"),
                open_path: runner.which("open"),
                caffeinate_path: runner.which("caffeinate"),
                pbcopy_path: runner.which("pbcopy"),
                ioreg_path: runner.which("ioreg"),
            },
            runner,
            max_ax_depth: DEFAULT_MACOS_AX_MAX_DEPTH,
            max_ax_nodes: DEFAULT_MACOS_AX_MAX_NODES,
            next_hold_seq: AtomicU64::new(1),
        })
    }

    pub fn toolchain(&self) -> &MacOsToolChain {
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

    /// Build the `screencapture` [`CommandSpec`] for full-display capture.
    pub fn build_display_capture_command(
        &self,
        display_index: Option<u32>,
        out_path: &str,
    ) -> CommandSpec {
        let mut args = vec!["-x".to_owned(), "-t".to_owned(), "png".to_owned()];
        if let Some(index) = display_index {
            args.push("-D".to_owned());
            args.push(index.to_string());
        }
        args.push(out_path.to_owned());
        CommandSpec::new("screencapture", args)
    }

    /// Build the `screencapture -R` [`CommandSpec`] for rectangular region capture.
    pub fn build_region_capture_command(
        &self,
        region: CaptureRegion,
        out_path: &str,
    ) -> CommandSpec {
        let rect = format!(
            "{},{},{},{}",
            region.x, region.y, region.width, region.height
        );
        CommandSpec::new("screencapture", ["-x", "-t", "png", "-R", &rect, out_path])
    }

    /// Build the `screencapture -l <cg_window_id>` [`CommandSpec`] for single-window capture.
    pub fn build_window_capture_command(&self, cg_window_id: &str, out_path: &str) -> CommandSpec {
        CommandSpec::new(
            "screencapture",
            ["-x", "-t", "png", "-l", cg_window_id, out_path],
        )
    }

    /// Build the `open -a` [`CommandSpec`] for launching an allowlisted macOS application.
    pub fn build_launch_app_command(
        &self,
        request: &LaunchAppRequest,
    ) -> Result<CommandSpec, DesktopError> {
        request.validate()?;
        if self.toolchain.open_path.is_none() {
            return Err(DesktopError::Backend(
                "macOS app launch unavailable: `open` utility not found on PATH".to_owned(),
            ));
        }
        let mut args = vec!["-a".to_owned(), request.app.clone()];
        if !request.args.is_empty() {
            args.push("--args".to_owned());
            args.extend(request.args.iter().cloned());
        }
        Ok(CommandSpec::new("open", args))
    }

    /// Build the scoped `caffeinate` [`CommandSpec`] for [`DisplayAwakeHold`].
    pub fn build_display_awake_command(
        &self,
        config: &DisplayAwakeConfig,
    ) -> Result<CommandSpec, DesktopError> {
        config.validate()?;
        if self.toolchain.caffeinate_path.is_none() {
            return Err(DesktopError::Backend(
                "macOS display-awake hold unavailable: `caffeinate` not found on PATH".to_owned(),
            ));
        }
        Ok(CommandSpec::new(
            "caffeinate",
            ["-d", "-i", "-t", &config.max_duration_secs.to_string()],
        ))
    }

    /// Build the JXA `osascript` command inspecting the macOS OS menu bar for a target app/window.
    pub fn build_menu_bar_command(&self, window_id: Option<&str>) -> CommandSpec {
        let script = format!(
            "function run(argv) {{ \
             ObjC.import('Foundation'); \
             const se = Application('System Events'); \
             const targetWin = argv.length > 0 && argv[0] ? String(argv[0]) : null; \
             let proc = null; \
             if (targetWin) {{ \
               const procs = se.processes(); \
               for (let p = 0; p < procs.length && !proc; p++) {{ \
                 const cand = procs[p]; \
                 let pidStr = ''; try {{ pidStr = String(cand.unixId()); }} catch (e) {{}} \
                 let wins = []; try {{ wins = cand.windows(); }} catch (e) {{ continue; }} \
                 for (let w = 0; w < wins.length; w++) {{ \
                   const win = wins[w]; \
                   let natId = ''; try {{ natId = String(win.id ? win.id() : ''); }} catch (e) {{}} \
                   if ((pidStr + '-' + w) === targetWin || (natId && natId === targetWin)) {{ proc = cand; break; }} \
                 }} \
               }} \
               if (!proc) {{ throw new Error('window not found: ' + targetWin); }} \
             }} else {{ \
               proc = se.processes.whose({{ frontmost: true }})()[0]; \
             }} \
             const maxDepth = {MAX_MENU_DEPTH}; const maxItems = {MAX_MENU_ITEMS}; \
             function walk(item, prefix, depth, state) {{ \
               if (depth >= maxDepth || state.count >= maxItems) {{ state.truncated = true; return null; }} \
               state.count++; \
               const title = String(item.title ? item.title() : ''); \
               if (!title) return null; \
               const path = prefix.concat([title]); \
               const children = []; \
               try {{ const sub = item.menus()[0].menuItems(); \
                 for (let i = 0; i < sub.length; i++) {{ \
                   const c = walk(sub[i], path, depth + 1, state); if (c) children.push(c); \
                 }} \
               }} catch (e) {{}} \
               return {{ title, path, enabled: Boolean(item.enabled()), checked: false, shortcut: null, children }}; \
             }} \
             const state = {{ count: 0, truncated: false }}; \
             const bars = proc ? proc.menuBars()[0].menuBarItems() : []; \
             const items = []; \
             for (let i = 0; i < bars.length; i++) {{ \
               const node = walk(bars[i], [], 0, state); if (node) items.push(node); \
             }} \
             return JSON.stringify({{ app: proc ? String(proc.name()) : null, window_id: targetWin, items, truncated: state.truncated }}); \
             }}"
        );
        let mut args = vec![
            "-l".to_owned(),
            "JavaScript".to_owned(),
            "-e".to_owned(),
            script,
        ];
        if let Some(wid) = window_id {
            args.push("--".to_owned());
            args.push(wid.to_owned());
        }
        CommandSpec::new("osascript", args)
    }

    /// Build the `ioreg` [`CommandSpec`] querying the I/O Registry `Root` node for
    /// `IOConsoleUsers` / `kCGSSessionSecureInputPID` without line truncation (`-w 0`).
    pub fn build_secure_input_command(&self) -> CommandSpec {
        CommandSpec::new("ioreg", ["-n", "Root", "-d", "1", "-w", "0"])
    }

    /// Build the JXA `osascript` command querying connected displays in Quartz top-left
    /// coordinates (converting `AppKit` bottom-left `NSScreen.frame` origins via the primary
    /// display height so display bounds align with `list_windows`, `CGEvent`, and
    /// `screencapture -R`).
    pub fn build_displays_command(&self) -> CommandSpec {
        let script = "ObjC.import('AppKit'); \
            const screens = $.NSScreen.screens; \
            const primaryH = screens.count > 0 ? screens.objectAtIndex(0).frame.size.height : 0; \
            const out = []; \
            for (let i = 0; i < screens.count; i++) { \
              const s = screens.objectAtIndex(i); \
              const f = s.frame; const scale = s.backingScaleFactor; \
              const qx = f.origin.x; const qy = primaryH - (f.origin.y + f.size.height); \
              out.push({ id: String(i + 1), name: String(s.localizedName.js || ('Display ' + (i + 1))), \
                x: Math.round(qx), y: Math.round(qy), \
                width: Math.round(f.size.width), height: Math.round(f.size.height), \
                scale: Number(scale), pixel_x: Math.max(0, Math.round(qx * scale)), \
                pixel_y: Math.max(0, Math.round(qy * scale)), \
                pixel_width: Math.round(f.size.width * scale), pixel_height: Math.round(f.size.height * scale), \
                is_primary: i === 0 }); \
            } \
            JSON.stringify(out);";
        CommandSpec::new("osascript", ["-l", "JavaScript", "-e", script])
    }

    /// Build the JXA `osascript` command querying a bounded AX UI tree for `window_id` across
    /// all running processes (including unfocused dialogs and `AXSecureTextField` prompts), failing
    /// closed when `window_id` does not match any window (`CS-34`, `R19`).
    pub fn build_ax_tree_command(&self, window_id: &str) -> CommandSpec {
        let script = format!(
            "function run(argv) {{ \
             const se = Application('System Events'); \
             const targetWin = argv.length > 0 ? String(argv[0]) : ''; \
             const maxDepth = {}; const maxNodes = {}; \
             let seq = 1; \
             function walk(el, depth) {{ \
               if (depth > maxDepth || seq > maxNodes) return null; \
               const id = 'ax-' + (seq++); \
               let role = 'AXUnknown', subrole = '', title = null, enabled = true, focused = false, val = null; \
               try {{ role = String(el.role()); }} catch (e) {{}} \
               try {{ subrole = String(el.subrole()); }} catch (e) {{}} \
               try {{ title = String(el.title() || el.name() || ''); }} catch (e) {{}} \
               try {{ enabled = Boolean(el.enabled()); }} catch (e) {{}} \
               try {{ focused = Boolean(el.focused()); }} catch (e) {{}} \
               const isSecure = subrole === 'AXSecureTextField'; \
               if (!isSecure) {{ try {{ const v = el.value(); if (v !== null && v !== undefined) val = String(v); }} catch (e) {{}} }} \
               const children = []; \
               if (depth < maxDepth) {{ try {{ const kids = el.uiElements(); for (let i = 0; i < kids.length; i++) {{ const c = walk(kids[i], depth + 1); if (c) children.push(c); }} }} catch (e) {{}} }} \
               return {{ ax_ref: id, role, subrole, title, value: val, enabled, focused, is_secure: isSecure, children }}; \
             }} \
             const procs = se.processes(); \
             let chosen = null; \
             for (let p = 0; p < procs.length && !chosen; p++) {{ \
               const proc = procs[p]; \
               let pidStr = ''; try {{ pidStr = String(proc.unixId()); }} catch (e) {{}} \
               let wins = []; try {{ wins = proc.windows(); }} catch (e) {{ continue; }} \
               for (let w = 0; w < wins.length; w++) {{ \
                 const win = wins[w]; \
                 let natId = ''; try {{ natId = String(win.id ? win.id() : ''); }} catch (e) {{}} \
                 if ((pidStr + '-' + w) === targetWin || (natId && natId === targetWin)) {{ chosen = win; break; }} \
               }} \
             }} \
             if (!chosen) {{ throw new Error('window not found: ' + targetWin); }} \
             return JSON.stringify([walk(chosen, 0)]); \
             }}",
            self.max_ax_depth, self.max_ax_nodes,
        );
        CommandSpec::new(
            "osascript",
            ["-l", "JavaScript", "-e", &script, "--", window_id],
        )
    }
}

impl<R: CommandRunner> DesktopBackend for MacOsNativeDesktopBackend<R> {
    fn displays(&self) -> Result<Vec<DesktopDisplay>, DesktopError> {
        let spec = self.build_displays_command();
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        let displays: Vec<DesktopDisplay> = serde_json::from_str(out.stdout_utf8()?.trim())
            .map_err(|err| {
                DesktopError::Backend(format!("failed to parse macOS displays JSON: {err}"))
            })?;
        if displays.is_empty() {
            return Err(DesktopError::Backend(
                "macOS NSScreen query returned zero displays".to_owned(),
            ));
        }
        Ok(displays)
    }

    fn list_windows(&self) -> Result<Vec<DesktopWindow>, DesktopError> {
        let script = "const se = Application('System Events'); \
            const out = []; \
            const procs = se.applicationProcesses(); \
            for (let p = 0; p < procs.length; p++) { \
              const proc = procs[p]; let front = false; \
              try { front = Boolean(proc.frontmost()); } catch (e) {} \
              let appName = ''; try { appName = String(proc.name()); } catch (e) {} \
              let pid = 0; try { pid = Number(proc.unixId()); } catch (e) {} \
              let wins = []; try { wins = proc.windows(); } catch (e) { continue; } \
              for (let w = 0; w < wins.length; w++) { \
                const win = wins[w]; \
                try { \
                  const pos = win.position(); const sz = win.size(); \
                  if (sz[0] > 0 && sz[1] > 0) { \
                    out.push({ id: String(pid) + '-' + w, title: String(win.name() || ''), app: appName, \
                      pid, x: pos[0], y: pos[1], width: sz[0], height: sz[1], focused: front && w === 0 }); \
                  } \
                } catch (e) {} \
              } \
            } \
            JSON.stringify(out);";
        let spec = CommandSpec::new("osascript", ["-l", "JavaScript", "-e", script]);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        serde_json::from_str(out.stdout_utf8()?.trim()).map_err(|err| {
            DesktopError::Backend(format!("failed to parse macOS windows JSON: {err}"))
        })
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
            backend: "macos-native".to_owned(),
            display_server: Some("quartz".to_owned()),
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
            rich_paste: self.toolchain.pbcopy_path.is_some(),
            paste_formats: if self.toolchain.pbcopy_path.is_some() {
                vec!["text/plain".to_owned()]
            } else {
                Vec::new()
            },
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

    /// Detect macOS secure keyboard entry via `ioreg -n Root -d 1 -w 0`, failing closed (`true`)
    /// whenever `ioreg` is unavailable, fails/times out, exits non-zero, returns non-UTF-8/empty
    /// output, omits `IOConsoleUsers`, or reports `kCGSSessionSecureInputPID` (`CS-34`, `R19`).
    fn secure_input_active(&self) -> bool {
        if self.toolchain.ioreg_path.is_none() {
            return true;
        }
        let spec = self.build_secure_input_command();
        let Ok(out) = self.runner.run(&spec) else {
            return true;
        };
        if out.exit_code != 0 {
            return true;
        }
        let Ok(text) = out.stdout_utf8() else {
            return true;
        };
        if text.trim().is_empty() {
            return true;
        }
        if text.contains("kCGSSessionSecureInputPID") || text.contains("CGSSessionSecureInputPID") {
            return true;
        }
        !text.contains("IOConsoleUsers")
    }

    fn ax_tree(&self, window_id: &str) -> Result<Vec<AxNode>, DesktopError> {
        let spec = self.build_ax_tree_command(window_id);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        parse_macos_ax_json(&out.stdout_utf8()?, self.max_ax_depth, self.max_ax_nodes)
    }

    fn capture_raw_frame(
        &self,
        display_id: Option<&str>,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError> {
        let displays = self.displays()?;
        let (index, display) = match display_id {
            Some(id) => displays
                .iter()
                .enumerate()
                .find(|(_, disp)| disp.id == id)
                .map(|(idx, disp)| {
                    (
                        u32::try_from(idx.saturating_add(1)).unwrap_or(1),
                        disp.clone(),
                    )
                })
                .ok_or_else(|| DesktopError::InvalidCoordinate {
                    message: format!("macOS display `{id}` not found"),
                })?,
            None => displays
                .iter()
                .enumerate()
                .find(|(_, disp)| disp.is_primary)
                .or_else(|| displays.first().map(|disp| (0, disp)))
                .map(|(idx, disp)| {
                    (
                        u32::try_from(idx.saturating_add(1)).unwrap_or(1),
                        disp.clone(),
                    )
                })
                .ok_or_else(|| DesktopError::Backend("no macOS displays reported".to_owned()))?,
        };
        let png = self
            .runner
            .run_capture_file(&|path| self.build_display_capture_command(Some(index), path))?;
        let frame = decode_png_to_rgba(&png)?;
        Ok((display, frame))
    }

    fn capture_region_raw(
        &self,
        display_id: Option<&str>,
        region: CaptureRegion,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError> {
        let displays = self.displays()?;
        let display = match display_id {
            Some(id) => displays
                .into_iter()
                .find(|disp| disp.id == id)
                .ok_or_else(|| DesktopError::InvalidCoordinate {
                    message: format!("macOS display `{id}` not found"),
                })?,
            None => displays
                .iter()
                .find(|disp| disp.is_primary)
                .or_else(|| displays.first())
                .cloned()
                .ok_or_else(|| DesktopError::Backend("no macOS displays reported".to_owned()))?,
        };
        region.validate_within_display(&display)?;
        let png = self
            .runner
            .run_capture_file(&|path| self.build_region_capture_command(region, path))?;
        let frame = decode_png_to_rgba(&png)?;
        Ok((display, frame))
    }

    fn capture_window_raw(
        &self,
        window_id: &str,
    ) -> Result<(DesktopDisplay, DesktopWindow, CapturedFrame), DesktopError> {
        let windows = self.list_windows()?;
        let window = windows
            .into_iter()
            .find(|win| win.id == window_id)
            .ok_or_else(|| DesktopError::WindowNotFound {
                window_id: window_id.to_owned(),
            })?;
        let displays = self.displays()?;
        let display = DisplaySelector::Active
            .select(displays, Some(&window))?
            .into_iter()
            .next()
            .ok_or_else(|| DesktopError::InvalidCoordinate {
                message: "no active display matched selector `Active`".to_owned(),
            })?;
        let clipped = intersect_window_with_display(&window, &display)?;
        let fully_visible = clipped.x == window.x
            && clipped.y == window.y
            && clipped.width == window.width
            && clipped.height == window.height;

        if fully_visible
            && !window_id.is_empty()
            && window_id.bytes().all(|byte| byte.is_ascii_digit())
        {
            let png = self
                .runner
                .run_capture_file(&|path| self.build_window_capture_command(window_id, path))?;
            let frame = decode_png_to_rgba(&png)?;
            return Ok((display, window, frame));
        }

        if let Ok(png) = self
            .runner
            .run_capture_file(&|path| self.build_region_capture_command(clipped, path))
        {
            Ok((display, window, decode_png_to_rgba(&png)?))
        } else {
            let (cap_disp, full_frame) = self.capture_raw_frame(Some(&display.id))?;
            let cropped = crop_display_frame_to_region(&cap_disp, &full_frame, clipped)?;
            Ok((cap_disp, window, cropped))
        }
    }

    fn dispatch_gesture(
        &mut self,
        _window_id: Option<&str>,
        gesture: &GestureSpec,
        mapped_start: DisplayMappedPoint,
        mapped_end: Option<DisplayMappedPoint>,
    ) -> Result<(), DesktopError> {
        let script = build_macos_gesture_jxa(gesture, mapped_start, mapped_end);
        let spec = CommandSpec::new("osascript", ["-l", "JavaScript", "-e", &script]);
        self.runner.run(&spec)?.ensure_success(&spec.program)
    }

    fn dispatch_keychord(
        &mut self,
        _window_id: Option<&str>,
        chord: &ParsedKeychord,
    ) -> Result<(), DesktopError> {
        let script = build_macos_keychord_applescript(chord)?;
        let spec = CommandSpec::new("osascript", ["-e", &script]);
        self.runner.run(&spec)?.ensure_success(&spec.program)
    }

    fn dispatch_type_text(
        &mut self,
        _window_id: Option<&str>,
        text: &str,
    ) -> Result<(), DesktopError> {
        // Transport typed text strictly via `stdin` (never argv) so secrets never appear in OS
        // process tables or Debug logs (`CS-54`, `R19`).
        let script = "ObjC.import('Foundation'); \
             const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile; \
             const ns = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding); \
             const text = ns ? ObjC.unwrap(ns) : ''; \
             if (text.length > 0) { Application('System Events').keystroke(text); }";
        let spec = CommandSpec::new("osascript", ["-l", "JavaScript", "-e", script])
            .with_stdin(text.as_bytes().to_vec());
        self.runner.run(&spec)?.ensure_success(&spec.program)
    }

    fn dispatch_paste(&mut self, window_id: Option<&str>, text: &str) -> Result<(), DesktopError> {
        if self.toolchain.pbcopy_path.is_none() {
            return Err(DesktopError::Backend(
                "macOS paste unavailable: `pbcopy` not found on PATH".to_owned(),
            ));
        }
        let copy_spec =
            CommandSpec::new("pbcopy", Vec::<String>::new()).with_stdin(text.as_bytes().to_vec());
        self.runner
            .run(&copy_spec)?
            .ensure_success(&copy_spec.program)?;

        let paste_chord = parse_and_validate_keychord("Meta+v", KeychordPolicy::default())?;
        self.dispatch_keychord(window_id, &paste_chord)
    }

    fn perform_ax_action(
        &mut self,
        window_id: &str,
        ax_ref: &str,
        action: &str,
        payload: Option<&str>,
    ) -> Result<(), DesktopError> {
        #[derive(Serialize)]
        struct MacAxActionPayload<'a> {
            window_id: &'a str,
            ax_ref: &'a str,
            action: &'a str,
            payload: &'a str,
        }
        let normalized_action = action.trim();
        if normalized_action.is_empty() {
            return Err(DesktopError::Backend(
                "macOS AX action name must not be empty".to_owned(),
            ));
        }
        let raw_payload = match normalized_action {
            "set_value" | "type" => payload.ok_or_else(|| {
                DesktopError::Backend(format!(
                    "macOS AX action `{normalized_action}` requires a payload"
                ))
            })?,
            _ => payload.unwrap_or(""),
        };
        let stdin_bytes = serde_json::to_vec(&MacAxActionPayload {
            window_id,
            ax_ref,
            action: normalized_action,
            payload: raw_payload,
        })
        .map_err(|err| {
            DesktopError::Backend(format!("failed serializing macOS AX action: {err}"))
        })?;

        let script = format!(
            "ObjC.import('Foundation'); \
             const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile; \
             const ns = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding); \
             const req = JSON.parse(ns ? ObjC.unwrap(ns) : '{{}}'); \
             const se = Application('System Events'); \
             const maxDepth = {}; const maxNodes = {}; \
             const procs = se.processes(); \
             let chosen = null; \
             for (let p = 0; p < procs.length && !chosen; p++) {{ \
               const proc = procs[p]; \
               let pidStr = ''; try {{ pidStr = String(proc.unixId()); }} catch (e) {{}} \
               let wins = []; try {{ wins = proc.windows(); }} catch (e) {{ continue; }} \
               for (let w = 0; w < wins.length; w++) {{ \
                 const win = wins[w]; \
                 let natId = ''; try {{ natId = String(win.id ? win.id() : ''); }} catch (e) {{}} \
                 if ((pidStr + '-' + w) === req.window_id || (natId && natId === req.window_id)) {{ chosen = win; break; }} \
               }} \
             }} \
             if (!chosen) {{ throw new Error('window not found: ' + req.window_id); }} \
             let seq = 1; let found = null; \
             function findEl(el, depth) {{ \
               if (found || depth > maxDepth || seq > maxNodes) return; \
               const id = 'ax-' + (seq++); \
               if (id === req.ax_ref) {{ found = el; return; }} \
               if (depth < maxDepth) {{ \
                 try {{ const kids = el.uiElements(); for (let i = 0; i < kids.length && !found; i++) {{ findEl(kids[i], depth + 1); }} }} catch (e) {{}} \
               }} \
             }} \
             findEl(chosen, 0); \
             if (!found) {{ throw new Error('AX element not found: ' + req.ax_ref); }} \
             let subrole = ''; try {{ subrole = String(found.subrole()); }} catch (e) {{}} \
             if (subrole === 'AXSecureTextField') {{ throw new Error('refusing action on AXSecureTextField'); }} \
             if (req.action === 'press' || req.action === 'click') {{ \
               let done = false; \
               try {{ found.actions.byName('AXPress').perform(); done = true; }} catch (e) {{}} \
               if (!done) {{ found.click(); }} \
             }} else if (req.action === 'set_value') {{ \
               found.value = String(req.payload); \
             }} else if (req.action === 'type') {{ \
               found.focused = true; \
               if (req.payload.length > 0) {{ se.keystroke(String(req.payload)); }} \
             }} else {{ \
               found.actions.byName(String(req.action)).perform(); \
             }}",
            self.max_ax_depth, self.max_ax_nodes,
        );
        let spec = CommandSpec::new("osascript", ["-l", "JavaScript", "-e", &script])
            .with_stdin(stdin_bytes);
        self.runner.run(&spec)?.ensure_success(&spec.program)
    }

    fn list_apps(&self) -> Result<Vec<DesktopApp>, DesktopError> {
        if self.toolchain.lsappinfo_path.is_none() {
            return Err(DesktopError::Backend(
                "macOS app listing unavailable: `lsappinfo` not found on PATH".to_owned(),
            ));
        }
        let spec = CommandSpec::new("lsappinfo", ["list"]);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        Ok(parse_lsappinfo_list(&out.stdout_utf8()?))
    }

    fn launch_app(&mut self, request: &LaunchAppRequest) -> Result<LaunchedApp, DesktopError> {
        let spec = self.build_launch_app_command(request)?;
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        Ok(LaunchedApp {
            app: request.app.clone(),
            resolved_id: request.app.clone(),
            pid: None,
            backend: "macos-native".to_owned(),
        })
    }

    fn inspect_menu_bar(&self, window_id: Option<&str>) -> Result<MenuBarSnapshot, DesktopError> {
        let spec = self.build_menu_bar_command(window_id);
        let out = self.runner.run(&spec)?;
        out.ensure_success(&spec.program)?;
        parse_macos_menu_bar_json(&out.stdout_utf8()?)
    }

    fn acquire_display_awake_hold(
        &self,
        config: &DisplayAwakeConfig,
    ) -> Result<DisplayAwakeHold, DesktopError> {
        let spec = self.build_display_awake_command(config)?;
        let child = self.runner.spawn_scoped(&spec)?;
        let seq = self.next_hold_seq.fetch_add(1, Ordering::Relaxed);
        Ok(DisplayAwakeHold::new(
            format!("macos-caffeinate-{seq}"),
            "macos-native",
            config,
            Box::new(ScopedProcessDisplayAwakeLease::new(child)),
        ))
    }
}
