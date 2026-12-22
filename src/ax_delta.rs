//! Incremental Accessibility Tree delta engine (`compute_ax_delta`) and instance-scoped
//! window baseline tracker (`AxDeltaTracker`), refactored N-API-free from
//! `oh-my-soup/crates/natives/src/desktop/ax_delta.rs`.

use std::collections::{BTreeMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::types::{AxNode, AxRole, DesktopError};

/// Flattened projection of an [`AxNode`] at its structural tree position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatAxEntry {
    pub ax_ref: String,
    pub parent_ref: Option<String>,
    pub index: u32,
    pub role: AxRole,
    pub native_role: String,
    pub title: Option<String>,
    pub description: Option<String>,
    /// Redacted to `Some("[REDACTED]")` for secure/password fields so deltas never leak secrets.
    pub value: Option<String>,
    pub selected: Option<bool>,
    pub enabled: bool,
    pub focused: bool,
    pub is_secure: bool,
    pub actions: Vec<String>,
    pub child_count: u32,
}

impl FlatAxEntry {
    fn same_content(&self, other: &Self) -> bool {
        self.role == other.role
            && self.native_role == other.native_role
            && self.title == other.title
            && self.description == other.description
            && self.value == other.value
            && self.selected == other.selected
            && self.enabled == other.enabled
            && self.focused == other.focused
            && self.is_secure == other.is_secure
            && self.actions == other.actions
            && self.child_count == other.child_count
    }
}

/// Focus shift between `prev` and `curr` AX snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxFocusChange {
    pub previous_focused_ref: Option<String>,
    pub current_focused_ref: Option<String>,
}

/// Structural sibling/parent move of an existing AX node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxNodeMove {
    pub ax_ref: String,
    pub old_parent_ref: Option<String>,
    pub old_index: u32,
    pub new_parent_ref: Option<String>,
    pub new_index: u32,
}

/// State or value modification on an existing AX node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxNodeChange {
    pub ax_ref: String,
    pub previous_value: Option<String>,
    pub current: FlatAxEntry,
    pub value_changed: bool,
    pub focus_changed: bool,
    pub state_changed: bool,
}

/// Minimal-token incremental delta between two accessibility trees (`prev` -> `curr`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxTreeDelta {
    /// Newly inserted nodes in tree order (e.g. newly opened modal dialog and its controls).
    pub added: Vec<FlatAxEntry>,
    /// `ax_ref` handles of nodes that disappeared since `prev`.
    pub removed: Vec<String>,
    /// Explicit focus transition if the focused `ax_ref` changed.
    pub focus_change: Option<AxFocusChange>,
    /// Existing nodes whose value, focus, title, enabled/selected state, or child count changed.
    pub changed: Vec<AxNodeChange>,
    /// Existing nodes that moved to a different parent or sibling index.
    pub moved: Vec<AxNodeMove>,
    /// Count of completely unchanged nodes omitted from this delta.
    pub unchanged_count: usize,
}

impl AxTreeDelta {
    /// True if nothing was added, removed, focused differently, changed, or moved.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.focus_change.is_none()
            && self.changed.is_empty()
            && self.moved.is_empty()
    }

    /// Render a compact minimal-token summary for multi-step computer-use turns.
    pub fn render_compact_summary(&self) -> String {
        if self.is_empty() {
            return format!(
                "AX delta: unchanged ({} nodes omitted)",
                self.unchanged_count
            );
        }
        let mut lines = Vec::new();
        if let Some(fc) = &self.focus_change {
            lines.push(format!(
                "focus: {:?} -> {:?}",
                fc.previous_focused_ref, fc.current_focused_ref
            ));
        }
        for entry in &self.added {
            lines.push(format!(
                "+ [ref={}] {} {:?}",
                entry.ax_ref,
                entry.role.as_str(),
                entry.title.as_deref().unwrap_or("")
            ));
        }
        for rem in &self.removed {
            lines.push(format!("- [ref={rem}]"));
        }
        for chg in &self.changed {
            lines.push(format!(
                "~ [ref={}] {} value={:?} focused={} (value_changed={}, focus_changed={}, state_changed={})",
                chg.ax_ref,
                chg.current.role.as_str(),
                chg.current.value,
                chg.current.focused,
                chg.value_changed,
                chg.focus_changed,
                chg.state_changed
            ));
        }
        for mv in &self.moved {
            lines.push(format!(
                "> [ref={}] ({:?}#{}) -> ({:?}#{})",
                mv.ax_ref, mv.old_parent_ref, mv.old_index, mv.new_parent_ref, mv.new_index
            ));
        }
        lines.push(format!(
            "(omitted {} unchanged nodes)",
            self.unchanged_count
        ));
        lines.join("\n")
    }
}

fn flatten_ax_forest(roots: &[AxNode]) -> Vec<FlatAxEntry> {
    fn visit(node: &AxNode, parent_ref: Option<&str>, index: u32, out: &mut Vec<FlatAxEntry>) {
        let safe_value = if node.role.is_password() || node.is_secure {
            node.value
                .as_ref()
                .filter(|value| !value.is_empty())
                .map(|_| "[REDACTED]".to_owned())
        } else {
            node.value.clone()
        };

        out.push(FlatAxEntry {
            ax_ref: node.ax_ref.clone(),
            parent_ref: parent_ref.map(str::to_owned),
            index,
            role: node.role.clone(),
            native_role: node.native_role.clone(),
            title: node.title.clone(),
            description: node.description.clone(),
            value: safe_value,
            selected: node.selected,
            enabled: node.enabled,
            focused: node.focused,
            is_secure: node.is_secure,
            actions: node.actions.clone(),
            child_count: u32::try_from(node.children.len()).unwrap_or(u32::MAX),
        });

        for (idx, child) in node.children.iter().enumerate() {
            visit(
                child,
                Some(node.ax_ref.as_str()),
                u32::try_from(idx).unwrap_or(u32::MAX),
                out,
            );
        }
    }

    let mut out = Vec::new();
    for (idx, root) in roots.iter().enumerate() {
        visit(root, None, u32::try_from(idx).unwrap_or(u32::MAX), &mut out);
    }
    out
}

/// Compute the structural, focus, and value/state delta between `prev` and `curr` AX trees,
/// omitting all unchanged subtrees.
pub fn compute_ax_delta(prev: &[AxNode], curr: &[AxNode]) -> AxTreeDelta {
    let prev_flat = flatten_ax_forest(prev);
    let curr_flat = flatten_ax_forest(curr);

    let prev_focused = prev_flat
        .iter()
        .rev()
        .find(|n| n.focused)
        .map(|n| n.ax_ref.clone());
    let curr_focused = curr_flat
        .iter()
        .rev()
        .find(|n| n.focused)
        .map(|n| n.ax_ref.clone());

    let focus_change = if prev_focused == curr_focused {
        None
    } else {
        Some(AxFocusChange {
            previous_focused_ref: prev_focused,
            current_focused_ref: curr_focused,
        })
    };

    let mut prev_by_ref: BTreeMap<String, FlatAxEntry> = BTreeMap::new();
    let mut prev_order: Vec<String> = Vec::with_capacity(prev_flat.len());
    for entry in prev_flat {
        prev_order.push(entry.ax_ref.clone());
        prev_by_ref.insert(entry.ax_ref.clone(), entry);
    }

    let mut seen_curr = HashSet::with_capacity(curr_flat.len());
    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut moved = Vec::new();
    let mut unchanged_count = 0usize;

    for now in curr_flat {
        seen_curr.insert(now.ax_ref.clone());
        if let Some(old) = prev_by_ref.get(&now.ax_ref) {
            let did_move = old.parent_ref != now.parent_ref || old.index != now.index;
            if did_move {
                moved.push(AxNodeMove {
                    ax_ref: now.ax_ref.clone(),
                    old_parent_ref: old.parent_ref.clone(),
                    old_index: old.index,
                    new_parent_ref: now.parent_ref.clone(),
                    new_index: now.index,
                });
            }

            let content_changed = !old.same_content(&now);
            if content_changed {
                let value_changed = old.value != now.value;
                let focus_changed = old.focused != now.focused;
                let state_changed = old.title != now.title
                    || old.description != now.description
                    || old.selected != now.selected
                    || old.enabled != now.enabled
                    || old.is_secure != now.is_secure
                    || old.actions != now.actions
                    || old.child_count != now.child_count
                    || old.role != now.role;
                changed.push(AxNodeChange {
                    ax_ref: now.ax_ref.clone(),
                    previous_value: old.value.clone(),
                    current: now,
                    value_changed,
                    focus_changed,
                    state_changed,
                });
            } else if !did_move {
                unchanged_count += 1;
            }
        } else {
            added.push(now);
        }
    }

    let mut removed = Vec::new();
    for old_ref in prev_order {
        if !seen_curr.contains(&old_ref) {
            removed.push(old_ref);
        }
    }

    AxTreeDelta {
        added,
        removed,
        focus_change,
        changed,
        moved,
        unchanged_count,
    }
}

/// Bounded LRU window limit matching upstream `WINDOW_LIMIT = 8` in `desktop/ax_delta.rs`.
pub const AX_DELTA_WINDOW_LIMIT: usize = 8;

#[derive(Debug, Clone)]
struct WindowBaseline {
    window_id: String,
    generation: String,
    roots: Vec<AxNode>,
}

/// Generation-tagged incremental AX delta envelope returned by [`AxDeltaTracker::observe_window`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionedAxDelta {
    pub window_id: String,
    pub baseline_generation: Option<String>,
    pub generation: String,
    pub delta: AxTreeDelta,
}

/// Instance-scoped per-window AX baseline tracker (zero global statics, RFC-0001 §6.2).
#[derive(Debug, Default)]
pub struct AxDeltaTracker {
    windows: VecDeque<WindowBaseline>,
    next_generation: u64,
}

impl AxDeltaTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Compute a [`VersionedAxDelta`] against `baseline_token` (or seed a fresh baseline when `None`).
    /// Rejects mismatched/evicted tokens fail-closed rather than silently reseeding.
    pub fn observe_window(
        &mut self,
        window_id: &str,
        baseline_token: Option<&str>,
        current_roots: Vec<AxNode>,
    ) -> Result<VersionedAxDelta, DesktopError> {
        let prev_roots: &[AxNode] = match baseline_token {
            None => &[],
            Some(tok) => {
                let found = self
                    .windows
                    .iter()
                    .find(|baseline| baseline.window_id == window_id && baseline.generation == tok)
                    .ok_or_else(|| DesktopError::AxRefNotFound {
                        ax_ref: format!(
                            "stale or missing AX baseline generation `{tok}` for window `{window_id}`"
                        ),
                    })?;
                &found.roots
            }
        };

        let delta = compute_ax_delta(prev_roots, &current_roots);
        self.next_generation += 1;
        let generation = format!("axgen-{}", self.next_generation);

        if let Some(pos) = self
            .windows
            .iter()
            .position(|baseline| baseline.window_id == window_id)
        {
            self.windows.remove(pos);
        }
        if self.windows.len() >= AX_DELTA_WINDOW_LIMIT {
            self.windows.pop_front();
        }
        self.windows.push_back(WindowBaseline {
            window_id: window_id.to_owned(),
            generation: generation.clone(),
            roots: current_roots,
        });

        Ok(VersionedAxDelta {
            window_id: window_id.to_owned(),
            baseline_generation: baseline_token.map(str::to_owned),
            generation,
            delta,
        })
    }
}
