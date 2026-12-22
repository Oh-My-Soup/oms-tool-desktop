//! Deterministic pure-Rust `VirtualLinuxDesktopBackend` simulating a multi-window
//! X11/Wayland + AT-SPI2 desktop environment (`2560x1440` `HiDPI` display, editor + terminal
//! windows, modal dialogs, `sudo`/polkit `PasswordText` prompts, and RGBA frame buffers)
//! for headless CI and Linux servers without an active `$DISPLAY`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    coords::DisplayMappedPoint,
    keys::{GestureSpec, ParsedKeychord},
    supervisor::DesktopBackend,
    types::{
        AxBounds, AxNode, AxRole, CapturedFrame, DesktopDisplay, DesktopError, DesktopWindow,
        FeatureCaps, FrontApp, ScreenState,
    },
};

/// Recorded input/mutation audit event on [`VirtualLinuxDesktopBackend`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum VirtualDesktopEvent {
    PointerGesture {
        window_id: Option<String>,
        gesture: GestureSpec,
        mapped_start: DisplayMappedPoint,
        mapped_end: Option<DisplayMappedPoint>,
    },
    Keychord {
        window_id: Option<String>,
        chord: String,
    },
    TypeText {
        window_id: Option<String>,
        text: String,
    },
    Paste {
        window_id: Option<String>,
        text: String,
    },
    AxAction {
        window_id: String,
        ax_ref: String,
        action: String,
        payload: Option<String>,
    },
}

/// Deterministic in-memory Linux AT-SPI2 / compositor desktop simulator.
#[derive(Debug, Clone)]
pub struct VirtualLinuxDesktopBackend {
    displays: Vec<DesktopDisplay>,
    windows: Vec<DesktopWindow>,
    ax_trees: BTreeMap<String, Vec<AxNode>>,
    secure_input_flag: bool,
    secure_input_holder: Option<String>,
    screen_state: ScreenState,
    events: Vec<VirtualDesktopEvent>,
    last_pointer_native: (u32, u32),
}

impl Default for VirtualLinuxDesktopBackend {
    fn default() -> Self {
        Self::standard_2560x1440()
    }
}

impl VirtualLinuxDesktopBackend {
    /// Standard `2560x1440` (`scale = 2.0` -> `1280x720` logical, `2560x1440` physical pixels)
    /// multi-window workspace containing a code editor (`win-editor`, focused) and terminal (`win-term`).
    pub fn standard_2560x1440() -> Self {
        let primary_display = DesktopDisplay {
            id: "eDP-1".to_owned(),
            name: "Virtual Linux Primary 2560x1440".to_owned(),
            x: 0,
            y: 0,
            width: 1280,
            height: 720,
            scale: 2.0,
            pixel_x: 0,
            pixel_y: 0,
            pixel_width: 2560,
            pixel_height: 1440,
            is_primary: true,
        };

        let editor_win = DesktopWindow {
            id: "win-editor".to_owned(),
            title: "OMS Workspace - Code Editor".to_owned(),
            app: "oms-editor".to_owned(),
            pid: Some(4100),
            x: 40,
            y: 30,
            width: 900,
            height: 620,
            focused: true,
        };

        let term_win = DesktopWindow {
            id: "win-term".to_owned(),
            title: "zsh — /home/oms".to_owned(),
            app: "oms-terminal".to_owned(),
            pid: Some(4200),
            x: 320,
            y: 120,
            width: 840,
            height: 520,
            focused: false,
        };

        let editor_ax = AxNode {
            ax_ref: "e1".to_owned(),
            role: AxRole::Window,
            native_role: "frame".to_owned(),
            title: Some("OMS Workspace - Code Editor".to_owned()),
            value: None,
            description: None,
            enabled: true,
            focused: false,
            selected: None,
            is_secure: false,
            bounds: Some(AxBounds {
                x: 40.0,
                y: 30.0,
                width: 900.0,
                height: 620.0,
            }),
            actions: Vec::new(),
            children: vec![
                AxNode {
                    ax_ref: "e2".to_owned(),
                    role: AxRole::Toolbar,
                    native_role: "tool-bar".to_owned(),
                    title: Some("Main Toolbar".to_owned()),
                    value: None,
                    description: None,
                    enabled: true,
                    focused: false,
                    selected: None,
                    is_secure: false,
                    bounds: Some(AxBounds {
                        x: 40.0,
                        y: 30.0,
                        width: 900.0,
                        height: 40.0,
                    }),
                    actions: Vec::new(),
                    children: vec![
                        AxNode {
                            ax_ref: "e3".to_owned(),
                            role: AxRole::Button,
                            native_role: "push-button".to_owned(),
                            title: Some("Run Checks".to_owned()),
                            value: None,
                            description: Some("Execute workspace checks".to_owned()),
                            enabled: true,
                            focused: false,
                            selected: None,
                            is_secure: false,
                            bounds: Some(AxBounds {
                                x: 60.0,
                                y: 36.0,
                                width: 110.0,
                                height: 28.0,
                            }),
                            actions: vec!["press".to_owned()],
                            children: Vec::new(),
                        },
                        AxNode {
                            ax_ref: "e4".to_owned(),
                            role: AxRole::Button,
                            native_role: "push-button".to_owned(),
                            title: Some("Open Settings".to_owned()),
                            value: None,
                            description: None,
                            enabled: true,
                            focused: false,
                            selected: None,
                            is_secure: false,
                            bounds: Some(AxBounds {
                                x: 180.0,
                                y: 36.0,
                                width: 120.0,
                                height: 28.0,
                            }),
                            actions: vec!["press".to_owned()],
                            children: Vec::new(),
                        },
                    ],
                },
                AxNode {
                    ax_ref: "e5".to_owned(),
                    role: AxRole::TextField,
                    native_role: "entry".to_owned(),
                    title: Some("Search Query".to_owned()),
                    value: Some("fn main".to_owned()),
                    description: None,
                    enabled: true,
                    focused: true,
                    selected: None,
                    is_secure: false,
                    bounds: Some(AxBounds {
                        x: 60.0,
                        y: 90.0,
                        width: 400.0,
                        height: 32.0,
                    }),
                    actions: vec!["focus".to_owned(), "set_value".to_owned()],
                    children: Vec::new(),
                },
                AxNode {
                    ax_ref: "e6".to_owned(),
                    role: AxRole::StaticText,
                    native_role: "label".to_owned(),
                    title: Some("Status: Ready".to_owned()),
                    value: Some("Ready".to_owned()),
                    description: None,
                    enabled: true,
                    focused: false,
                    selected: None,
                    is_secure: false,
                    bounds: Some(AxBounds {
                        x: 60.0,
                        y: 610.0,
                        width: 300.0,
                        height: 24.0,
                    }),
                    actions: Vec::new(),
                    children: Vec::new(),
                },
            ],
        };

        let term_ax = AxNode {
            ax_ref: "t1".to_owned(),
            role: AxRole::Window,
            native_role: "frame".to_owned(),
            title: Some("zsh — /home/oms".to_owned()),
            value: None,
            description: None,
            enabled: true,
            focused: false,
            selected: None,
            is_secure: false,
            bounds: Some(AxBounds {
                x: 320.0,
                y: 120.0,
                width: 840.0,
                height: 520.0,
            }),
            actions: Vec::new(),
            children: vec![AxNode {
                ax_ref: "t2".to_owned(),
                role: AxRole::TextArea,
                native_role: "terminal".to_owned(),
                title: Some("Terminal Buffer".to_owned()),
                value: Some("oms@linux:~$ ".to_owned()),
                description: None,
                enabled: true,
                focused: false,
                selected: None,
                is_secure: false,
                bounds: Some(AxBounds {
                    x: 320.0,
                    y: 150.0,
                    width: 840.0,
                    height: 490.0,
                }),
                actions: vec!["focus".to_owned()],
                children: Vec::new(),
            }],
        };

        let mut ax_trees = BTreeMap::new();
        ax_trees.insert("win-editor".to_owned(), vec![editor_ax]);
        ax_trees.insert("win-term".to_owned(), vec![term_ax]);

        Self {
            displays: vec![primary_display],
            windows: vec![editor_win, term_win],
            ax_trees,
            secure_input_flag: false,
            secure_input_holder: None,
            screen_state: ScreenState::default(),
            events: Vec::new(),
            last_pointer_native: (1280, 720),
        }
    }

    /// Borrow all recorded input/action events dispatched to this virtual desktop.
    pub fn recorded_events(&self) -> &[VirtualDesktopEvent] {
        &self.events
    }

    /// Last native physical pixel coordinate `(x, y)` touched by a pointer gesture.
    pub fn last_pointer_native(&self) -> (u32, u32) {
        self.last_pointer_native
    }

    /// Toggle OS-level secure keyboard entry (e.g. terminal secure input / polkit grab).
    pub fn set_secure_input(&mut self, active: bool, holder_app: Option<&str>) {
        self.secure_input_flag = active;
        self.secure_input_holder = holder_app.map(str::to_owned);
    }

    /// Simulate opening a polkit / `sudo` authentication dialog containing a focused `PasswordText` field!
    pub fn open_password_dialog(&mut self, window_id: &str) {
        self.clear_all_focus_in_window(window_id);
        let dialog = AxNode {
            ax_ref: "pwd-dlg".to_owned(),
            role: AxRole::ModalDialog,
            native_role: "dialog".to_owned(),
            title: Some("Authentication Required (polkit)".to_owned()),
            value: None,
            description: Some("Enter administrator password".to_owned()),
            enabled: true,
            focused: false,
            selected: None,
            is_secure: false,
            bounds: Some(AxBounds {
                x: 340.0,
                y: 220.0,
                width: 420.0,
                height: 200.0,
            }),
            actions: Vec::new(),
            children: vec![
                AxNode {
                    ax_ref: "pwd-input".to_owned(),
                    role: AxRole::PasswordText,
                    native_role: "password-text".to_owned(),
                    title: Some("Password".to_owned()),
                    value: Some("hunter2".to_owned()),
                    description: None,
                    enabled: true,
                    focused: true,
                    selected: None,
                    is_secure: true,
                    bounds: Some(AxBounds {
                        x: 360.0,
                        y: 280.0,
                        width: 360.0,
                        height: 32.0,
                    }),
                    actions: vec!["focus".to_owned()],
                    children: Vec::new(),
                },
                AxNode {
                    ax_ref: "pwd-cancel".to_owned(),
                    role: AxRole::Button,
                    native_role: "push-button".to_owned(),
                    title: Some("Cancel".to_owned()),
                    value: None,
                    description: None,
                    enabled: true,
                    focused: false,
                    selected: None,
                    is_secure: false,
                    bounds: Some(AxBounds {
                        x: 620.0,
                        y: 350.0,
                        width: 90.0,
                        height: 30.0,
                    }),
                    actions: vec!["press".to_owned()],
                    children: Vec::new(),
                },
            ],
        };

        if let Some(roots) = self.ax_trees.get_mut(window_id) {
            if let Some(root) = roots.first_mut() {
                root.children.push(dialog);
            }
        }
    }

    /// Close a simulated modal dialog by its `dialog_ref` and restore focus to `restore_focus_ref`.
    pub fn close_dialog(
        &mut self,
        window_id: &str,
        dialog_ref: &str,
        restore_focus_ref: Option<&str>,
    ) {
        if let Some(roots) = self.ax_trees.get_mut(window_id) {
            for root in roots.iter_mut() {
                root.children.retain(|child| child.ax_ref != dialog_ref);
            }
        }
        if let Some(focus_ref) = restore_focus_ref {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "restoring focus is best effort; the dialog is already closed"
            )]
            let _ = self.focus_ax_node(window_id, focus_ref);
        }
    }

    /// Focus a specific `AxNode` inside `window_id`, clearing previous focus in that window.
    pub fn focus_ax_node(&mut self, window_id: &str, target_ref: &str) -> Result<(), DesktopError> {
        self.clear_all_focus_in_window(window_id);
        let roots =
            self.ax_trees
                .get_mut(window_id)
                .ok_or_else(|| DesktopError::WindowNotFound {
                    window_id: window_id.to_owned(),
                })?;
        for root in roots {
            if let Some(node) = root.find_by_ref_mut(target_ref) {
                node.focused = true;
                return Ok(());
            }
        }
        Err(DesktopError::AxRefNotFound {
            ax_ref: target_ref.to_owned(),
        })
    }

    fn clear_all_focus_in_window(&mut self, window_id: &str) {
        fn clear(node: &mut AxNode) {
            node.focused = false;
            for child in &mut node.children {
                clear(child);
            }
        }
        if let Some(roots) = self.ax_trees.get_mut(window_id) {
            for root in roots {
                clear(root);
            }
        }
    }
}

impl DesktopBackend for VirtualLinuxDesktopBackend {
    fn displays(&self) -> Result<Vec<DesktopDisplay>, DesktopError> {
        Ok(self.displays.clone())
    }

    fn list_windows(&self) -> Result<Vec<DesktopWindow>, DesktopError> {
        Ok(self.windows.clone())
    }

    fn front_app(&self) -> Result<Option<FrontApp>, DesktopError> {
        Ok(self.windows.iter().find(|w| w.focused).map(|w| FrontApp {
            app: w.app.clone(),
            pid: w.pid,
            window_id: Some(w.id.clone()),
            title: Some(w.title.clone()),
        }))
    }

    fn feature_caps(&self) -> Result<FeatureCaps, DesktopError> {
        let primary_scale = self.displays.first().map_or(1.0, |display| display.scale);
        Ok(FeatureCaps {
            backend: "virtual-linux".to_owned(),
            display_server: Some("wayland+atspi2-sim".to_owned()),
            capture: true,
            input: true,
            ax: true,
            background_window_input: true,
            takeover: true,
            canvas: true,
            overlay: false,
            raw_window_feed: true,
            raw_display_feed: true,
            gestures: !self.secure_input_flag,
            ax_delta: true,
            rich_paste: true,
            paste_formats: vec!["text/plain".to_owned(), "text/html".to_owned()],
            viewer: false,
            system_audio: false,
            agent_cursor: true,
            secure_input: self.secure_input_flag,
            secure_input_app: self.secure_input_holder.clone(),
            display_count: u32::try_from(self.displays.len()).unwrap_or(1),
            dpi_scale: primary_scale,
            screen_state: self.screen_state,
        })
    }

    fn secure_input_active(&self) -> bool {
        self.secure_input_flag
    }

    fn ax_tree(&self, window_id: &str) -> Result<Vec<AxNode>, DesktopError> {
        self.ax_trees
            .get(window_id)
            .cloned()
            .ok_or_else(|| DesktopError::WindowNotFound {
                window_id: window_id.to_owned(),
            })
    }

    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
        reason = "window geometry is the small fixed set built by the constructor; pixel coordinates are non-negative and clamped to the frame"
    )]
    fn capture_raw_frame(
        &self,
        display_id: Option<&str>,
    ) -> Result<(DesktopDisplay, CapturedFrame), DesktopError> {
        let disp = match display_id {
            Some(id) => self
                .displays
                .iter()
                .find(|display| display.id == id)
                .cloned()
                .ok_or_else(|| DesktopError::InvalidCoordinate {
                    message: format!("display `{id}` not found"),
                })?,
            None => self.displays.first().cloned().ok_or_else(|| {
                DesktopError::Backend("no virtual displays configured".to_owned())
            })?,
        };

        // Render a deterministic synthetic desktop buffer at native physical resolution (e.g. 2560x1440):
        // dark slate background + window rectangles + cursor marker at `last_pointer_native`.
        let mut frame =
            CapturedFrame::solid(disp.pixel_width, disp.pixel_height, [24, 30, 42, 255])?;
        let scale = disp.scale;
        let fw = disp.pixel_width as usize;
        let fh = disp.pixel_height as usize;

        for win in &self.windows {
            let x0 = ((f64::from(win.x.max(0)) * scale).round() as usize).min(fw);
            let y0 = ((f64::from(win.y.max(0)) * scale).round() as usize).min(fh);
            let x1 =
                ((f64::from(win.x.max(0) + win.width as i32) * scale).round() as usize).min(fw);
            let y1 =
                ((f64::from(win.y.max(0) + win.height as i32) * scale).round() as usize).min(fh);
            let color: [u8; 4] = if win.focused {
                [56, 74, 112, 255]
            } else {
                [40, 48, 64, 255]
            };
            // Paint a compact header strip for fast deterministic rendering even at 2560x1440!
            let header_y1 = (y0 + 32).min(y1);
            for py in y0..header_y1 {
                let row_off = py * fw * 4;
                for px in x0..x1 {
                    let idx = row_off + px * 4;
                    #[expect(
                        clippy::indexing_slicing,
                        reason = "px < fw and py < fh, and the frame holds fw * fh * 4 bytes"
                    )]
                    frame.rgba[idx..idx + 4].copy_from_slice(&color);
                }
            }
        }

        // Paint 3x3 crosshair at `last_pointer_native`
        let cx = (self.last_pointer_native.0 as usize).min(fw.saturating_sub(1));
        let cy = (self.last_pointer_native.1 as usize).min(fh.saturating_sub(1));
        for py in cy.saturating_sub(1)..=(cy + 1).min(fh.saturating_sub(1)) {
            for px in cx.saturating_sub(1)..=(cx + 1).min(fw.saturating_sub(1)) {
                let idx = (py * fw + px) * 4;
                #[expect(
                    clippy::indexing_slicing,
                    reason = "px <= fw - 1 and py <= fh - 1 of a non-empty fw * fh * 4 byte frame"
                )]
                frame.rgba[idx..idx + 4].copy_from_slice(&[255, 96, 64, 255]);
            }
        }

        Ok((disp, frame))
    }

    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "mapped native pixels lie inside a u32 sized frame and are clamped non-negative"
    )]
    fn dispatch_gesture(
        &mut self,
        window_id: Option<&str>,
        gesture: &GestureSpec,
        mapped_start: DisplayMappedPoint,
        mapped_end: Option<DisplayMappedPoint>,
    ) -> Result<(), DesktopError> {
        let landing = mapped_end.unwrap_or(mapped_start);
        self.last_pointer_native = (
            landing.native_pixel_x.round().max(0.0) as u32,
            landing.native_pixel_y.round().max(0.0) as u32,
        );
        self.events.push(VirtualDesktopEvent::PointerGesture {
            window_id: window_id.map(str::to_owned),
            gesture: gesture.clone(),
            mapped_start,
            mapped_end,
        });
        Ok(())
    }

    fn dispatch_keychord(
        &mut self,
        window_id: Option<&str>,
        chord: &ParsedKeychord,
    ) -> Result<(), DesktopError> {
        self.events.push(VirtualDesktopEvent::Keychord {
            window_id: window_id.map(str::to_owned),
            chord: chord.raw.clone(),
        });
        Ok(())
    }

    fn dispatch_type_text(
        &mut self,
        window_id: Option<&str>,
        text: &str,
    ) -> Result<(), DesktopError> {
        let target_win = window_id.map(str::to_owned).or_else(|| {
            self.windows
                .iter()
                .find(|w| w.focused)
                .map(|w| w.id.clone())
        });
        if let Some(wid) = &target_win {
            if let Some(roots) = self.ax_trees.get_mut(wid) {
                append_to_focused_node(roots, text);
            }
        }
        self.events.push(VirtualDesktopEvent::TypeText {
            window_id: target_win,
            text: text.to_owned(),
        });
        Ok(())
    }

    fn dispatch_paste(&mut self, window_id: Option<&str>, text: &str) -> Result<(), DesktopError> {
        let target_win = window_id.map(str::to_owned).or_else(|| {
            self.windows
                .iter()
                .find(|w| w.focused)
                .map(|w| w.id.clone())
        });
        if let Some(wid) = &target_win {
            if let Some(roots) = self.ax_trees.get_mut(wid) {
                append_to_focused_node(roots, text);
            }
        }
        self.events.push(VirtualDesktopEvent::Paste {
            window_id: target_win,
            text: text.to_owned(),
        });
        Ok(())
    }

    fn perform_ax_action(
        &mut self,
        window_id: &str,
        ax_ref: &str,
        action: &str,
        payload: Option<&str>,
    ) -> Result<(), DesktopError> {
        // Simulate deterministic UI transitions on the standard editor window so `act` + `expect`
        // and `compute_ax_delta` tests can observe real state transitions!
        let open_settings_modal = {
            let roots =
                self.ax_trees
                    .get_mut(window_id)
                    .ok_or_else(|| DesktopError::WindowNotFound {
                        window_id: window_id.to_owned(),
                    })?;

            let mut target_found = false;
            let mut should_open_settings = false;
            for root in roots.iter_mut() {
                if let Some(node) = root.find_by_ref_mut(ax_ref) {
                    target_found = true;
                    match action {
                        "set_value" => {
                            node.value = Some(payload.unwrap_or("").to_owned());
                            node.focused = true;
                        }
                        "type" => {
                            let existing = node.value.clone().unwrap_or_default();
                            node.value = Some(format!("{existing}{}", payload.unwrap_or("")));
                            node.focused = true;
                        }
                        "focus" => {
                            node.focused = true;
                        }
                        "press" if node.title.as_deref() == Some("Open Settings") => {
                            should_open_settings = true;
                        }
                        _ => {}
                    }
                    break;
                }
            }
            if !target_found {
                return Err(DesktopError::AxRefNotFound {
                    ax_ref: ax_ref.to_owned(),
                });
            }
            if action == "press" {
                // Pressing "Run Checks" (`e3`) updates status label `e6` to `"Checks Passed"`!
                if ax_ref == "e3" {
                    for root in roots.iter_mut() {
                        if let Some(status) = root.find_by_ref_mut("e6") {
                            status.title = Some("Status: Checks Passed".to_owned());
                            status.value = Some("Checks Passed".to_owned());
                        }
                    }
                }
            }
            should_open_settings
        };

        if matches!(action, "set_value" | "type" | "focus") {
            self.focus_ax_node(window_id, ax_ref)?;
        }

        if open_settings_modal {
            self.clear_all_focus_in_window(window_id);
            let modal = AxNode {
                ax_ref: "dlg-settings".to_owned(),
                role: AxRole::ModalDialog,
                native_role: "dialog".to_owned(),
                title: Some("Workspace Settings".to_owned()),
                value: None,
                description: None,
                enabled: true,
                focused: false,
                selected: None,
                is_secure: false,
                bounds: Some(AxBounds {
                    x: 240.0,
                    y: 140.0,
                    width: 500.0,
                    height: 320.0,
                }),
                actions: Vec::new(),
                children: vec![
                    AxNode {
                        ax_ref: "dlg-theme-input".to_owned(),
                        role: AxRole::TextField,
                        native_role: "entry".to_owned(),
                        title: Some("Theme Name".to_owned()),
                        value: Some("Solarized Dark".to_owned()),
                        description: None,
                        enabled: true,
                        focused: true,
                        selected: None,
                        is_secure: false,
                        bounds: Some(AxBounds {
                            x: 270.0,
                            y: 200.0,
                            width: 320.0,
                            height: 30.0,
                        }),
                        actions: vec!["focus".to_owned(), "set_value".to_owned()],
                        children: Vec::new(),
                    },
                    AxNode {
                        ax_ref: "dlg-save-btn".to_owned(),
                        role: AxRole::Button,
                        native_role: "push-button".to_owned(),
                        title: Some("Save Settings".to_owned()),
                        value: None,
                        description: None,
                        enabled: true,
                        focused: false,
                        selected: None,
                        is_secure: false,
                        bounds: Some(AxBounds {
                            x: 610.0,
                            y: 400.0,
                            width: 110.0,
                            height: 32.0,
                        }),
                        actions: vec!["press".to_owned()],
                        children: Vec::new(),
                    },
                ],
            };
            if let Some(roots) = self.ax_trees.get_mut(window_id) {
                if let Some(root) = roots.first_mut() {
                    root.children.push(modal);
                }
            }
        }

        self.events.push(VirtualDesktopEvent::AxAction {
            window_id: window_id.to_owned(),
            ax_ref: ax_ref.to_owned(),
            action: action.to_owned(),
            payload: payload.map(str::to_owned),
        });
        Ok(())
    }
}

fn append_to_focused_node(roots: &mut [AxNode], text: &str) -> bool {
    for node in roots {
        if append_to_focused_node(&mut node.children, text) {
            return true;
        }
        if node.focused {
            let cur = node.value.clone().unwrap_or_default();
            node.value = Some(format!("{cur}{text}"));
            return true;
        }
    }
    false
}
