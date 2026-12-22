# oms-tool-desktop

Desktop observation and control tools for [OMS](https://github.com/Oh-My-Soup/oms-next). The only backend so far is a simulated Linux desktop, on Linux, macOS and Windows alike, so the tools do not see or control your real screen.

## Use

```bash
oms-next module enable desktop --apply
```

Nothing else needs to be running. The simulated desktop has one 2560x1440 display with an editor window and a terminal window.

| Tool | What it does | Available in |
| --- | --- | --- |
| `desktop_observe` | Read-only: capabilities, windows, front app, screenshot, accessibility tree and its changes, expectations | `oms-next` and the standalone server |
| `desktop` | Everything above, plus pointer gestures, key chords, typing, pasting and element actions | `oms-next` and the standalone server |
| `desktop_act` | Actions that change the desktop | Standalone server only |

- Screenshots are scaled to fit 1280x896, and pointer coordinates are mapped back to the display.
- Typing, pasting, key chords and unredacted screenshots are refused while secure input or a password field is active, and when the tool cannot check for one.
- Key chords such as `Alt+F4` and `Meta+Q` are blocked by default. The standalone `oms-tool-desktop` server allows them with `--allow-destructive-chords`.

## Permissions

- Process: the `desktop-observe` and `desktop-act` program handles, without network access

## Development

Requires Rust 1.100.1. Clone `oms-contracts`, `oms-engine` and `oms-platform` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
