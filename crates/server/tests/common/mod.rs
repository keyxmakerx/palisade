//! Shared test helpers.
#![allow(dead_code)]

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
/// SHA-256 of [`EICAR`].
#[allow(dead_code)]
pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// PING, VERSION, INSTREAM (FOUND on EICAR) and MULTISCAN (a hit, an error and a
/// limit hit; 1500 hits for a path ending in `/many`).
pub async fn fake_clamd() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    serve_fake_clamd(listener);
    port
}

/// A free port nobody listens on yet: clamd there refuses connections.
pub async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    l.local_addr().expect("addr").port()
}

/// Start the fake clamd on `port` later, e.g. once it "finished loading".
pub async fn fake_clamd_on(port: u16) {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind again");
    serve_fake_clamd(listener);
}

/// Serve [`fake_clamd`]'s replies on `listener`.
pub fn serve_fake_clamd(listener: TcpListener) {
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut cmd = Vec::new();
                let mut b = [0u8; 1];
                while s.read_exact(&mut b).await.is_ok() && b[0] != 0 {
                    cmd.push(b[0]);
                }
                let reply: Vec<u8> = match cmd.as_slice() {
                    b"zPING" => b"PONG\0".to_vec(),
                    b"zSTATS" => b"POOLS: 1\n\nSTATE: VALID PRIMARY\nTHREADS: live 3  idle 1 max 10 idle-timeout 30\nQUEUE: 0 items\n\tSTATS 0.000025 \n\nMEMSTATS: heap N/A mmap N/A used N/A free N/A releasable N/A pools 1 pools_used 1.000M pools_total 2.000M\nEND\0".to_vec(),
                    b"zVERSION" => b"ClamAV 1.4.0/27000/Thu Nov 12 09:00:00 2026\0".to_vec(),
                    b"zINSTREAM" => {
                        let mut data = Vec::new();
                        loop {
                            let mut len = [0u8; 4];
                            if s.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let n = u32::from_be_bytes(len) as usize;
                            if n == 0 {
                                break;
                            }
                            let mut chunk = vec![0u8; n];
                            if s.read_exact(&mut chunk).await.is_err() {
                                return;
                            }
                            data.extend_from_slice(&chunk);
                        }
                        if data.windows(EICAR.len()).any(|w| w == EICAR) {
                            b"stream: Eicar-Test-Signature FOUND\0".to_vec()
                        } else {
                            b"stream: OK\0".to_vec()
                        }
                    }
                    c if c.starts_with(b"zMULTISCAN ") && c.ends_with(b"/many") => {
                        let p = String::from_utf8_lossy(&c[11..]).into_owned();
                        let mut r = String::new();
                        for i in 0..1500 {
                            r.push_str(&format!("{p}/f{i:05}: Eicar-Test-Signature FOUND\0"));
                        }
                        r.into_bytes()
                    }
                    c if c.starts_with(b"zMULTISCAN ") => {
                        let p = String::from_utf8_lossy(&c[11..]).into_owned();
                        format!(
                            "{p}/eicar.com: Eicar-Test-Signature FOUND\0{p}/locked: Can't open file or directory ERROR\0{p}/huge.iso: Heuristics.Limits.Exceeded.MaxFileSize FOUND\0"
                        )
                        .into_bytes()
                    }
                    _ => b"UNKNOWN COMMAND\0".to_vec(),
                };
                let _ = s.write_all(&reply).await;
            });
        }
    });
}

/// A clamd that accepts and reads but never answers.
pub async fn silent_clamd() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 8192];
                while matches!(s.read(&mut b).await, Ok(n) if n > 0) {}
            });
        }
    });
    port
}

/// A clamd that loads `.hsb` lines from `dir` on RELOAD and keeps the old ones when a
/// file there holds `POISON` (a failed concurrent reload). INSTREAM reports a loaded
/// hash as `<name>.UNOFFICIAL`. Returns the port and the RELOAD count.
pub async fn loading_clamd(
    dir: std::path::PathBuf,
) -> (u16, std::sync::Arc<std::sync::Mutex<u32>>) {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    let engine: Arc<Mutex<HashMap<String, String>>> = Arc::default();
    let reloads: Arc<Mutex<u32>> = Arc::default();
    let r2 = reloads.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let (engine, dir, reloads) = (engine.clone(), dir.clone(), r2.clone());
            tokio::spawn(async move {
                let mut cmd = Vec::new();
                let mut b = [0u8; 1];
                while s.read_exact(&mut b).await.is_ok() && b[0] != 0 {
                    cmd.push(b[0]);
                }
                let reply = match cmd.as_slice() {
                    b"zPING" => "PONG".to_owned(),
                    b"zVERSION" => "ClamAV 1.4.0/27000/Thu Nov 12 09:00:00 2026".to_owned(),
                    b"zRELOAD" => {
                        *reloads.lock().expect("lock") += 1;
                        let mut next = HashMap::new();
                        let mut broken = false;
                        for e in std::fs::read_dir(&dir).expect("dir").filter_map(Result::ok) {
                            let n = e.file_name().to_string_lossy().into_owned();
                            if n.ends_with(".tmp") || e.path().is_dir() {
                                continue;
                            }
                            let text = std::fs::read_to_string(e.path()).unwrap_or_default();
                            broken |= text.contains("POISON");
                            if n.ends_with(".hsb") {
                                for l in text.lines() {
                                    let f: Vec<&str> = l.split(':').collect();
                                    if f.len() >= 3 {
                                        next.insert(f[0].to_owned(), f[2].to_owned());
                                    }
                                }
                            }
                        }
                        if !broken {
                            *engine.lock().expect("lock") = next;
                        }
                        "RELOADING".to_owned()
                    }
                    b"zINSTREAM" => {
                        let mut data = Vec::new();
                        loop {
                            let mut len = [0u8; 4];
                            if s.read_exact(&mut len).await.is_err() {
                                return;
                            }
                            let n = u32::from_be_bytes(len) as usize;
                            if n == 0 {
                                break;
                            }
                            let mut c = vec![0u8; n];
                            if s.read_exact(&mut c).await.is_err() {
                                return;
                            }
                            data.extend_from_slice(&c);
                        }
                        let hash = palisade::sigsets::format::sha256_hex(&data);
                        match engine.lock().expect("lock").get(&hash) {
                            Some(n) => format!("stream: {n}.UNOFFICIAL FOUND"),
                            None => "stream: OK".to_owned(),
                        }
                    }
                    _ => "UNKNOWN COMMAND".to_owned(),
                };
                let _ = s.write_all(format!("{reply}\0").as_bytes()).await;
            });
        }
    });
    (port, reloads)
}
