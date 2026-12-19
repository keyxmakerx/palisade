//! decoyd: Palisade's decoy service. See docs/DECOY-SERVICE.md.
//!
//! `decoyd` serves; `decoyd healthcheck` checks the listener; `decoyd probe
//! idle|http|file` runs a preflight workload; `decoyd preflight-script` prints
//! the host preflight script, so the image is all a host needs.

use std::process::ExitCode;

use palisade_decoy::daemon;

const SCRIPT: &str = include_str!("../decoy-preflight.sh");

fn main() -> ExitCode {
    // nosemgrep: rust.lang.security.args, rust.lang.security.args.args -- argv[0] is skipped; the rest only picks a subcommand
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot start: {e}");
            return ExitCode::FAILURE;
        }
    };
    let r = match args.first().map(String::as_str) {
        None | Some("serve") => rt.block_on(daemon::run()),
        Some("healthcheck") => healthcheck(),
        Some("probe") => rt.block_on(daemon::probe::run(args.get(1).map_or("", String::as_str))),
        Some("preflight-script") => {
            print!("{SCRIPT}");
            Ok(())
        }
        Some("--version" | "version") => {
            println!("decoyd {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some(_) => Err(
            "usage: decoyd [serve|healthcheck|probe idle|http|file|preflight-script|--version]"
                .into(),
        ),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            daemon::log("error", "decoy.failed", &e);
            ExitCode::FAILURE
        }
    }
}

/// The listener takes connections (it closes them at once while stopped).
fn healthcheck() -> Result<(), String> {
    let listen = std::env::var("DECOY_LISTEN").unwrap_or_else(|_| daemon::DEFAULT_LISTEN.into());
    let port = listen.rsplit(':').next().unwrap_or("8080");
    let addr = format!("127.0.0.1:{port}");
    let a: std::net::SocketAddr = addr.parse().map_err(|e| format!("{addr}: {e}"))?;
    std::net::TcpStream::connect_timeout(&a, std::time::Duration::from_secs(3))
        .map(|_| ())
        .map_err(|e| format!("decoyd is not listening on {addr}: {e}"))
}
