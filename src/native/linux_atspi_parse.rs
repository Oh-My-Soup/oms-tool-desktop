//! Parsers for Linux AT-SPI2 D-Bus responses from both `busctl --json=short` (JSON envelopes)
//! and `gdbus call` (`GLib` `GVariant` text tuples) (`#![forbid(unsafe_code)]`, `CS-34`).

use serde_json::Value;

use crate::{native::linux::LinuxAxTool, types::DesktopError};

pub(super) fn format_gvariant_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

pub(super) fn parse_dbus_string(
    ax_tool: LinuxAxTool,
    stdout: &str,
) -> Result<String, DesktopError> {
    match ax_tool {
        LinuxAxTool::Busctl => {
            let val: Value = serde_json::from_str(stdout.trim()).map_err(|err| {
                DesktopError::Backend(format!("failed parsing busctl string JSON: {err}"))
            })?;
            val.get("data")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    DesktopError::Backend("unexpected busctl string JSON envelope".to_owned())
                })
        }
        LinuxAxTool::Gdbus => {
            let strings = extract_gvariant_strings(stdout)?;
            strings.into_iter().next().ok_or_else(|| {
                DesktopError::Backend("unexpected gdbus string GVariant tuple".to_owned())
            })
        }
    }
}

pub(super) fn parse_dbus_variant_string(
    ax_tool: LinuxAxTool,
    stdout: &str,
) -> Result<String, DesktopError> {
    match ax_tool {
        LinuxAxTool::Busctl => {
            let val: Value = serde_json::from_str(stdout.trim()).map_err(|err| {
                DesktopError::Backend(format!("failed parsing busctl variant JSON: {err}"))
            })?;
            val.get("data")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|inner| inner.get("data"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    DesktopError::Backend("unexpected busctl variant string JSON".to_owned())
                })
        }
        LinuxAxTool::Gdbus => parse_dbus_string(LinuxAxTool::Gdbus, stdout),
    }
}

pub(super) fn parse_dbus_children(
    ax_tool: LinuxAxTool,
    stdout: &str,
) -> Result<Vec<(String, String)>, DesktopError> {
    match ax_tool {
        LinuxAxTool::Busctl => {
            let val: Value = serde_json::from_str(stdout.trim()).map_err(|err| {
                DesktopError::Backend(format!("failed parsing busctl GetChildren JSON: {err}"))
            })?;
            let entries = val
                .get("data")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    DesktopError::Backend("unexpected busctl GetChildren JSON envelope".to_owned())
                })?;
            let mut out = Vec::new();
            for entry in entries {
                if let Some(pair) = entry.as_array() {
                    if let (Some(bus), Some(path)) = (
                        pair.first().and_then(Value::as_str),
                        pair.get(1).and_then(Value::as_str),
                    ) {
                        if !bus.is_empty() && path.starts_with('/') {
                            out.push((bus.to_owned(), path.to_owned()));
                        }
                    }
                }
            }
            Ok(out)
        }
        LinuxAxTool::Gdbus => {
            let strings = extract_gvariant_strings(stdout)?;
            if strings.len() % 2 != 0 {
                return Err(DesktopError::Backend(
                    "malformed gdbus GetChildren GVariant output".to_owned(),
                ));
            }
            let mut out = Vec::new();
            let mut iter = strings.into_iter();
            while let (Some(bus), Some(path)) = (iter.next(), iter.next()) {
                if !bus.is_empty() && path.starts_with('/') {
                    out.push((bus, path));
                }
            }
            Ok(out)
        }
    }
}

pub(super) fn parse_dbus_state(
    ax_tool: LinuxAxTool,
    stdout: &str,
) -> Result<(u32, u32), DesktopError> {
    match ax_tool {
        LinuxAxTool::Busctl => {
            let val: Value = serde_json::from_str(stdout.trim()).map_err(|err| {
                DesktopError::Backend(format!("failed parsing busctl GetState JSON: {err}"))
            })?;
            let words = val
                .get("data")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    DesktopError::Backend("unexpected busctl GetState JSON envelope".to_owned())
                })?;
            let low = words
                .first()
                .and_then(Value::as_u64)
                .and_then(|num| u32::try_from(num).ok())
                .unwrap_or(0);
            let high = words
                .get(1)
                .and_then(Value::as_u64)
                .and_then(|num| u32::try_from(num).ok())
                .unwrap_or(0);
            Ok((low, high))
        }
        LinuxAxTool::Gdbus => {
            let trimmed = stdout.trim();
            if !trimmed.starts_with('(') || !trimmed.ends_with(')') || !trimmed.contains('[') {
                return Err(DesktopError::Backend(format!(
                    "unexpected gdbus GetState GVariant output `{trimmed}`"
                )));
            }
            let parsed_words = parse_gvariant_u32_list(trimmed)?;
            Ok((
                parsed_words.first().copied().unwrap_or(0),
                parsed_words.get(1).copied().unwrap_or(0),
            ))
        }
    }
}

fn parse_gvariant_u32_list(stdout: &str) -> Result<Vec<u32>, DesktopError> {
    let Some((_, after_open)) = stdout.split_once('[') else {
        return Err(DesktopError::Backend(format!(
            "missing `[` in gdbus GetState GVariant output `{stdout}`"
        )));
    };
    let Some((inner, _)) = after_open.rsplit_once(']') else {
        return Err(DesktopError::Backend(format!(
            "missing `]` in gdbus GetState GVariant output `{stdout}`"
        )));
    };
    let trimmed_inner = inner.trim();
    if trimmed_inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut words = Vec::new();
    for part in trimmed_inner.split(',') {
        let token = part.trim().strip_prefix("uint32").unwrap_or(part).trim();
        let parsed = token.parse::<u32>().map_err(|err| {
            DesktopError::Backend(format!(
                "invalid uint32 token `{token}` in gdbus GetState output: {err}"
            ))
        })?;
        words.push(parsed);
    }
    Ok(words)
}

pub(super) fn parse_dbus_actions(
    ax_tool: LinuxAxTool,
    stdout: &str,
) -> Result<Vec<String>, DesktopError> {
    match ax_tool {
        LinuxAxTool::Busctl => {
            let val: Value = serde_json::from_str(stdout.trim()).map_err(|err| {
                DesktopError::Backend(format!("failed parsing busctl GetActions JSON: {err}"))
            })?;
            let entries = val
                .get("data")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    DesktopError::Backend("unexpected busctl GetActions JSON envelope".to_owned())
                })?;
            let mut out = Vec::new();
            for entry in entries {
                if let Some(name) = entry
                    .as_array()
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_str)
                {
                    if !name.is_empty() {
                        out.push(name.to_owned());
                    }
                }
            }
            Ok(out)
        }
        LinuxAxTool::Gdbus => {
            let strings = extract_gvariant_strings(stdout)?;
            if strings.len() % 3 != 0 {
                return Err(DesktopError::Backend(
                    "malformed gdbus GetActions GVariant output".to_owned(),
                ));
            }
            let mut out = Vec::new();
            for [name, _, _] in strings.as_chunks::<3>().0 {
                if !name.is_empty() {
                    out.push(name.clone());
                }
            }
            Ok(out)
        }
    }
}

pub(super) fn parse_dbus_bool(ax_tool: LinuxAxTool, stdout: &str) -> Result<bool, DesktopError> {
    match ax_tool {
        LinuxAxTool::Busctl => {
            let val: Value = serde_json::from_str(stdout.trim()).map_err(|err| {
                DesktopError::Backend(format!("failed parsing busctl boolean JSON: {err}"))
            })?;
            val.get("data")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_bool)
                .ok_or_else(|| {
                    DesktopError::Backend("unexpected busctl boolean JSON envelope".to_owned())
                })
        }
        LinuxAxTool::Gdbus => {
            let trimmed = stdout.trim();
            if trimmed == "(true,)" || trimmed == "(true)" {
                Ok(true)
            } else if trimmed == "(false,)" || trimmed == "(false)" {
                Ok(false)
            } else {
                Err(DesktopError::Backend(format!(
                    "unexpected gdbus boolean GVariant output `{trimmed}`"
                )))
            }
        }
    }
}

/// Extract quoted string literals (`'...'` or `"..."`) from `GLib` `gdbus call` `GVariant` text output.
fn extract_gvariant_strings(raw: &str) -> Result<Vec<String>, DesktopError> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('(') || !trimmed.ends_with(')') {
        return Err(DesktopError::Backend(format!(
            "invalid gdbus GVariant tuple: `{trimmed}`"
        )));
    }
    let mut out = Vec::new();
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\'' && ch != '"' {
            continue;
        }
        let quote = ch;
        let mut buf = String::new();
        let mut closed = false;
        while let Some(inner) = chars.next() {
            if inner == '\\' {
                let Some(escaped) = chars.next() else {
                    return Err(DesktopError::Backend(
                        "unterminated escape in gdbus GVariant string".to_owned(),
                    ));
                };
                match escaped {
                    '\\' => buf.push('\\'),
                    '\'' => buf.push('\''),
                    '"' => buf.push('"'),
                    'n' => buf.push('\n'),
                    'r' => buf.push('\r'),
                    't' => buf.push('\t'),
                    other => buf.push(other),
                }
            } else if inner == quote {
                closed = true;
                break;
            } else {
                buf.push(inner);
            }
        }
        if !closed {
            return Err(DesktopError::Backend(
                "unterminated string literal in gdbus GVariant output".to_owned(),
            ));
        }
        out.push(buf);
    }
    Ok(out)
}
