//! `oms-tool-desktop` — Standalone confined Protobuf stdio RPC server binary
//! (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §6.2, §7 Phase 3).

#![forbid(unsafe_code)]

use oms_contracts::ConnectionEpoch;
use oms_tool_desktop::{
    serve_tool_stdio, DesktopSupervisorConfig, KeychordPolicy, VirtualLinuxDesktopBackend,
};
use std::env;
use std::process::ExitCode;
use std::time::Duration;

struct CliOptions {
    connection_epoch: ConnectionEpoch,
    allow_destructive_chords: bool,
}

fn parse_epoch(raw: &str) -> Result<ConnectionEpoch, String> {
    let val: u64 = raw
        .parse()
        .map_err(|e| format!("invalid --connection-epoch `{raw}`: {e}"))?;
    if val == 0 {
        return Err("--connection-epoch must be >= 1".to_owned());
    }
    Ok(ConnectionEpoch::new(val))
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut allow_destructive_chords = false;

    while let Some(arg) = iter.next() {
        if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_epoch(val)?;
        } else if arg == "--allow-destructive-chords" {
            allow_destructive_chords = true;
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    Ok(CliOptions {
        connection_epoch,
        allow_destructive_chords,
    })
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("oms-tool-desktop: {msg}");
            return ExitCode::from(2);
        }
    };

    let backend = VirtualLinuxDesktopBackend::standard_2560x1440();
    let config = DesktopSupervisorConfig {
        keychord_policy: KeychordPolicy {
            allow_destructive_chords: opts.allow_destructive_chords,
        },
        require_explicit_rpc_capabilities: true,
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("oms-tool-desktop: failed to build Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = rt.block_on(serve_tool_stdio(backend, config, opts.connection_epoch));
    rt.shutdown_timeout(Duration::from_millis(250));

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oms-tool-desktop: RPC server exited with error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn cli_parser_validates_epochs_and_chord_policy() {
        let defaults = parse_cli_args(args(&["oms-tool-desktop"])).expect("defaults");
        assert_eq!(defaults.connection_epoch, ConnectionEpoch::initial());
        assert!(!defaults.allow_destructive_chords);

        let configured = parse_cli_args(args(&[
            "oms-tool-desktop",
            "--connection-epoch=9",
            "--allow-destructive-chords",
        ]))
        .expect("configured");
        assert_eq!(configured.connection_epoch, ConnectionEpoch::new(9));
        assert!(configured.allow_destructive_chords);

        assert!(parse_cli_args(args(&["oms-tool-desktop", "--connection-epoch", "0"])).is_err());
        assert!(parse_cli_args(args(&["oms-tool-desktop", "--bad"])).is_err());
    }
}
