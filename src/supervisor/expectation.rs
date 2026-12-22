//! Target lookup and checks on the accessibility tree.

use serde::{Deserialize, Serialize};

use crate::types::{AxNode, AxRole, DesktopError, normalize_ax_ref};

/// Post-action assertion checked against the window's live AX tree after `act` (or standalone `expect`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExpectCondition {
    /// Any node in the window has a `title` or `value` containing `substring` (case-insensitive).
    TextContains { substring: String },
    /// Specific `ax_ref` exists in the window's AX tree.
    NodePresent { ax_ref: String },
    /// Specific `ax_ref` holds focus (`focused == true`).
    NodeFocused { ax_ref: String },
    /// Specific `ax_ref` has exact `value`.
    ValueEquals { ax_ref: String, expected: String },
    /// Any node with `role` exists in the window's AX tree (e.g. `modal_dialog`).
    RolePresent { role: AxRole },
}

impl ExpectCondition {
    pub fn describe(&self) -> String {
        match self {
            Self::TextContains { substring } => format!("text_contains({substring:?})"),
            Self::NodePresent { ax_ref } => format!("node_present({ax_ref})"),
            Self::NodeFocused { ax_ref } => format!("node_focused({ax_ref})"),
            Self::ValueEquals { ax_ref, expected } => {
                format!("value_equals({ax_ref}, {expected:?})")
            }
            Self::RolePresent { role } => format!("role_present({})", role.as_str()),
        }
    }
}

pub(super) fn resolve_act_candidate<'a>(roots: &'a [AxNode], target: &str) -> Option<&'a AxNode> {
    fn find_matching<'a>(
        node: &'a AxNode,
        needle: &str,
        require_interactive: bool,
    ) -> Option<&'a AxNode> {
        let interactive_ok =
            !require_interactive || node.role.is_interactive() || !node.actions.is_empty();
        if interactive_ok {
            let title_match = node
                .title
                .as_deref()
                .is_some_and(|title| title.to_ascii_lowercase().contains(needle));
            let desc_match = node
                .description
                .as_deref()
                .is_some_and(|description| description.to_ascii_lowercase().contains(needle));
            if title_match || desc_match {
                return Some(node);
            }
        }
        for child in &node.children {
            if let Some(found) = find_matching(child, needle, require_interactive) {
                return Some(found);
            }
        }
        None
    }

    let norm_ref = normalize_ax_ref(target);
    // 1. Exact `ax_ref` match
    for root in roots {
        if let Some(exact) = root.find_by_ref(&norm_ref) {
            return Some(exact);
        }
    }

    // 2. Case-insensitive title/description match on interactive controls first, then any node
    let needle = target.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }

    for root in roots {
        if let Some(found) = find_matching(root, &needle, true) {
            return Some(found);
        }
    }
    for root in roots {
        if let Some(found) = find_matching(root, &needle, false) {
            return Some(found);
        }
    }
    None
}

pub(super) fn verify_expect_condition(
    roots: &[AxNode],
    condition: &ExpectCondition,
) -> Result<(), DesktopError> {
    fn any_node(roots: &[AxNode], pred: &dyn Fn(&AxNode) -> bool) -> bool {
        fn walk(node: &AxNode, pred: &dyn Fn(&AxNode) -> bool) -> bool {
            if pred(node) {
                return true;
            }
            node.children.iter().any(|child| walk(child, pred))
        }
        roots.iter().any(|root| walk(root, pred))
    }

    match condition {
        ExpectCondition::TextContains { substring } => {
            let needle = substring.to_ascii_lowercase();
            let ok = any_node(roots, &|node| {
                node.title
                    .as_deref()
                    .is_some_and(|title| title.to_ascii_lowercase().contains(&needle))
                    || (!node.role.is_password()
                        && !node.is_secure
                        && node
                            .value
                            .as_deref()
                            .is_some_and(|value| value.to_ascii_lowercase().contains(&needle)))
            });
            if ok {
                Ok(())
            } else {
                Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!("no AX node title or value contained `{substring}`"),
                })
            }
        }
        ExpectCondition::NodePresent { ax_ref } => {
            let ok = roots.iter().any(|root| root.find_by_ref(ax_ref).is_some());
            if ok {
                Ok(())
            } else {
                Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!("AX ref `{ax_ref}` not present in window"),
                })
            }
        }
        ExpectCondition::NodeFocused { ax_ref } => {
            let found = roots.iter().find_map(|root| root.find_by_ref(ax_ref));
            match found {
                Some(node) if node.focused => Ok(()),
                Some(_) => Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!("AX ref `{ax_ref}` exists but is not focused"),
                }),
                None => Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!("AX ref `{ax_ref}` not found"),
                }),
            }
        }
        ExpectCondition::ValueEquals { ax_ref, expected } => {
            let found = roots.iter().find_map(|root| root.find_by_ref(ax_ref));
            match found {
                Some(node) if node.role.is_password() || node.is_secure => {
                    Err(DesktopError::SecureInputBlocked {
                        operation: "expect.value_equals".to_owned(),
                        reason: format!(
                            "AX ref `{ax_ref}` is a protected password/secure entry field"
                        ),
                    })
                }
                Some(node) if node.value.as_deref() == Some(expected.as_str()) => Ok(()),
                Some(node) => Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!(
                        "AX ref `{ax_ref}` value was {:?}, expected {expected:?}",
                        node.value
                    ),
                }),
                None => Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!("AX ref `{ax_ref}` not found"),
                }),
            }
        }
        ExpectCondition::RolePresent { role } => {
            let ok = any_node(roots, &|n| &n.role == role);
            if ok {
                Ok(())
            } else {
                Err(DesktopError::ExpectConditionFailed {
                    condition: condition.describe(),
                    reason: format!("no AX node with role `{}` present", role.as_str()),
                })
            }
        }
    }
}
