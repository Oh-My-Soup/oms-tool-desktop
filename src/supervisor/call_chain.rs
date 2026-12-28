//! `call` chains of one or two steps.

use serde_json::{Value, json};

use crate::{
    apps::LaunchAppRequest,
    keys::{CallChainStep, GestureSpec, Modifiers, MouseButton, is_read_only_call_chain},
    supervisor::{
        backend::DesktopBackend,
        session::{DesktopActRequest, DesktopSupervisor, redact_secure_ax_node},
    },
    types::{AxNode, DesktopError, normalize_ax_ref},
};

impl<B: DesktopBackend> DesktopSupervisor<B> {
    /// Execute a 1- or 2-step computer-use `call` chain (`desktop.windows()`, `desktop.window(id).observe()`,
    /// `desktop.window(id).axDelta()`, `desktop.window(id).click(x, y)`, `desktop.ref(e3).perform("press")`, etc.).
    pub fn execute_call_chain(
        &mut self,
        chain: &[CallChainStep],
        caller_epoch: Option<u64>,
    ) -> Result<Value, DesktopError> {
        let is_read_only = is_read_only_call_chain(chain)?;
        if !is_read_only {
            self.check_mutation_lease(caller_epoch)?;
        }

        let Some((root, hops)) = chain.split_first() else {
            return Err(DesktopError::InvalidCallChain {
                message: "action `call` requires a non-empty `chain`".to_owned(),
            });
        };
        let Some(step) = hops.first() else {
            return match root.method.as_str() {
                "capabilities" | "features" => {
                    serde_json::to_value(self.feature_caps()?).map_err(map_serde_err)
                }
                "displays" => serde_json::to_value(self.displays()?).map_err(map_serde_err),
                "apps.list" => serde_json::to_value(self.list_apps(None)?).map_err(map_serde_err),
                "apps.open" => {
                    let app = extract_str_arg(&root.args, 0, "app")?.to_owned();
                    let launched = self.launch_app(
                        &LaunchAppRequest {
                            app,
                            args: Vec::new(),
                        },
                        caller_epoch,
                    )?;
                    serde_json::to_value(launched).map_err(map_serde_err)
                }
                "windows" | "list_windows" => {
                    serde_json::to_value(self.list_windows()?).map_err(map_serde_err)
                }
                "frontApp" | "front_app" | "focusedWindow" => {
                    serde_json::to_value(self.front_app()?).map_err(map_serde_err)
                }
                "screenshot" => {
                    serde_json::to_value(self.capture_frame(None)?).map_err(map_serde_err)
                }
                "observe" => {
                    serde_json::to_value(self.observe(None, None, false)?).map_err(map_serde_err)
                }
                "click" => {
                    let (x, y) = extract_xy_args(&root.args)?;
                    let receipt = self.gesture(
                        None,
                        GestureSpec::Click {
                            x,
                            y,
                            button: MouseButton::Left,
                            modifiers: Modifiers::default(),
                        },
                        caller_epoch,
                    )?;
                    serde_json::to_value(receipt).map_err(map_serde_err)
                }
                "press" | "keys" => {
                    let chord = extract_str_arg(&root.args, 0, "keychord")?;
                    let parsed = self.keys(None, chord, caller_epoch)?;
                    serde_json::to_value(parsed).map_err(map_serde_err)
                }
                "type" => {
                    let text = extract_str_arg(&root.args, 0, "text")?;
                    self.type_text(None, text, caller_epoch)?;
                    Ok(json!({ "typed": text.chars().count() }))
                }
                "paste" => {
                    let text = extract_str_arg(&root.args, 0, "text")?;
                    self.paste(None, text, caller_epoch)?;
                    Ok(json!({ "pasted": text.chars().count() }))
                }
                other => Err(DesktopError::InvalidCallChain {
                    message: format!("unhandled root call method `{other}`"),
                }),
            };
        };

        match root.method.as_str() {
            "window" => {
                let win_id = extract_str_arg(&root.args, 0, "window_id")?;
                match step.method.as_str() {
                    "observe" => serde_json::to_value(self.observe(Some(win_id), None, false)?)
                        .map_err(map_serde_err),
                    "ax" => {
                        let mut roots = self.ax_tree(win_id)?;
                        for root in &mut roots {
                            redact_secure_ax_node(root);
                        }
                        let text = roots
                            .iter()
                            .map(AxNode::render_ax_text)
                            .collect::<Vec<_>>()
                            .join("\n");
                        Ok(json!({ "window_id": win_id, "ax_text": text, "roots": roots }))
                    }
                    "axDelta" | "ax_delta" => {
                        let baseline = step.args.first().and_then(Value::as_str);
                        let delta = self.observe_ax_delta(win_id, baseline)?;
                        serde_json::to_value(delta).map_err(map_serde_err)
                    }
                    "menu.items" => serde_json::to_value(self.inspect_menu_bar(Some(win_id))?)
                        .map_err(map_serde_err),
                    "screenshot" => serde_json::to_value(self.capture_window_frame(win_id)?)
                        .map_err(map_serde_err),
                    "click" => {
                        let (x, y) = extract_xy_args(&step.args)?;
                        let receipt = self.gesture(
                            Some(win_id),
                            GestureSpec::Click {
                                x,
                                y,
                                button: MouseButton::Left,
                                modifiers: Modifiers::default(),
                            },
                            caller_epoch,
                        )?;
                        serde_json::to_value(receipt).map_err(map_serde_err)
                    }
                    "press" => {
                        let chord = extract_str_arg(&step.args, 0, "keychord")?;
                        let parsed = self.keys(Some(win_id), chord, caller_epoch)?;
                        serde_json::to_value(parsed).map_err(map_serde_err)
                    }
                    "type" => {
                        let text = extract_str_arg(&step.args, 0, "text")?;
                        self.type_text(Some(win_id), text, caller_epoch)?;
                        Ok(json!({ "window_id": win_id, "typed": text.chars().count() }))
                    }
                    "paste" => {
                        let text = extract_str_arg(&step.args, 0, "text")?;
                        self.paste(Some(win_id), text, caller_epoch)?;
                        Ok(json!({ "window_id": win_id, "pasted": text.chars().count() }))
                    }
                    other => Err(DesktopError::InvalidCallChain {
                        message: format!("unhandled window handle method `{other}`"),
                    }),
                }
            }
            "display" => {
                let disp_id = extract_str_arg(&root.args, 0, "display_id")?;
                match step.method.as_str() {
                    "screenshot" | "captureScoped" => {
                        serde_json::to_value(self.capture_frame(Some(disp_id))?)
                            .map_err(map_serde_err)
                    }
                    "observe" => serde_json::to_value(self.observe(None, Some(disp_id), false)?)
                        .map_err(map_serde_err),
                    other => Err(DesktopError::InvalidCallChain {
                        message: format!("unhandled display handle method `{other}`"),
                    }),
                }
            }
            "ref" => {
                let raw_ref = extract_str_arg(&root.args, 0, "ax_ref")?;
                let norm_ref = normalize_ax_ref(raw_ref);
                if matches!(
                    step.method.as_str(),
                    "press" | "click" | "perform" | "setValue" | "set_value"
                ) {
                    self.check_secure_input_freeze("act", None)?;
                }
                let (win_id, node) = self.find_node_across_windows(&norm_ref)?;
                match step.method.as_str() {
                    "value" => {
                        let val = if node.role.is_password() || node.is_secure {
                            node.value.map(|_| "[REDACTED]".to_owned())
                        } else {
                            node.value
                        };
                        Ok(json!({ "window_id": win_id, "ref": norm_ref, "value": val }))
                    }
                    "bounds" => {
                        Ok(json!({ "window_id": win_id, "ref": norm_ref, "bounds": node.bounds }))
                    }
                    "actions" => {
                        Ok(json!({ "window_id": win_id, "ref": norm_ref, "actions": node.actions }))
                    }
                    "press" | "click" | "perform" => {
                        let outcome = self.act(
                            DesktopActRequest {
                                window_id: win_id,
                                target: norm_ref,
                                type_text: None,
                                set_value: None,
                                dry_run: false,
                                expect: None,
                            },
                            caller_epoch,
                        )?;
                        serde_json::to_value(outcome).map_err(map_serde_err)
                    }
                    "setValue" | "set_value" => {
                        let new_val = extract_str_arg(&step.args, 0, "value")?.to_owned();
                        let outcome = self.act(
                            DesktopActRequest {
                                window_id: win_id,
                                target: norm_ref,
                                type_text: None,
                                set_value: Some(new_val),
                                dry_run: false,
                                expect: None,
                            },
                            caller_epoch,
                        )?;
                        serde_json::to_value(outcome).map_err(map_serde_err)
                    }
                    other => Err(DesktopError::InvalidCallChain {
                        message: format!("unhandled ref handle method `{other}`"),
                    }),
                }
            }
            other => Err(DesktopError::InvalidCallChain {
                message: format!("unsupported handle root `{other}`"),
            }),
        }
    }

    fn find_node_across_windows(&self, target_ref: &str) -> Result<(String, AxNode), DesktopError> {
        let mut unreadable = None;
        for win in self.backend.list_windows()? {
            match self.backend.ax_tree(&win.id) {
                Ok(roots) => {
                    let found = roots.iter().find_map(|root| root.find_by_ref(target_ref));
                    if let Some(node) = found {
                        return Ok((win.id, node.clone()));
                    }
                }
                Err(error) => unreadable = Some(error),
            }
        }
        // The element can be in a window whose tree could not be read.
        Err(unreadable.unwrap_or_else(|| DesktopError::AxRefNotFound {
            ax_ref: target_ref.to_owned(),
        }))
    }
}

fn extract_str_arg<'a>(args: &'a [Value], idx: usize, name: &str) -> Result<&'a str, DesktopError> {
    args.get(idx)
        .and_then(Value::as_str)
        .ok_or_else(|| DesktopError::InvalidCallChain {
            message: format!("expected string argument `{name}` at index {idx}"),
        })
}

fn extract_xy_args(args: &[Value]) -> Result<(f64, f64), DesktopError> {
    let x = args
        .first()
        .and_then(Value::as_f64)
        .ok_or_else(|| DesktopError::InvalidCallChain {
            message: "expected numeric `x` coordinate at index 0".to_owned(),
        })?;
    let y = args
        .get(1)
        .and_then(Value::as_f64)
        .ok_or_else(|| DesktopError::InvalidCallChain {
            message: "expected numeric `y` coordinate at index 1".to_owned(),
        })?;
    Ok((x, y))
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "passed directly to map_err, which hands over the error by value"
)]
pub(super) fn map_serde_err(error: serde_json::Error) -> DesktopError {
    DesktopError::Backend(format!("JSON serialization failed: {error}"))
}
