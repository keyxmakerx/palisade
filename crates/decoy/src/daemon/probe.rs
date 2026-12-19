//! Short workloads the preflight script times from the host: idle, HTTP, files.
//!
//! Each prints `ready` once started and `done` when its work is over, then
//! sleeps so the script can read the container's CPU counter between the two.
//! They touch only loopback and /tmp.

use std::io::{Read, Write};
use std::time::Duration;

pub const HTTP_REQUESTS: usize = 300;
pub const FILE_OPS: usize = 10_000;

fn mark(s: &str) {
    println!("{s}");
    let _ = std::io::stdout().flush();
}

pub async fn run(what: &str) -> Result<(), String> {
    match what {
        "idle" => {
            mark("ready");
            tokio::time::sleep(Duration::from_secs(10)).await;
            mark("done");
        }
        "http" => {
            let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
            let addr = l.local_addr().map_err(|e| e.to_string())?;
            std::thread::spawn(move || {
                for s in l.incoming().flatten() {
                    let mut s = s;
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                }
            });
            mark("ready");
            for _ in 0..HTTP_REQUESTS {
                let mut c = std::net::TcpStream::connect(addr).map_err(|e| e.to_string())?;
                c.write_all(b"GET / HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n")
                    .map_err(|e| e.to_string())?;
                let mut out = Vec::new();
                let _ = c.read_to_end(&mut out);
            }
            mark("done");
        }
        "file" => {
            let mut id = [0u8; 16];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id)
                .map_err(|_| "no randomness".to_string())?;
            let name: String = id.iter().map(|b| format!("{b:02x}")).collect();
            // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- random name, created with create_new so a planted link is refused
            let p = std::env::temp_dir().join(format!("decoyd-probe-{name}"));
            {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&p)
                    .map_err(|e| e.to_string())?;
                f.write_all(&[7u8; 512]).map_err(|e| e.to_string())?;
            }
            mark("ready");
            let mut buf = [0u8; 512];
            for _ in 0..FILE_OPS {
                let _ = std::fs::metadata(&p);
                if let Ok(mut f) = std::fs::File::open(&p) {
                    let _ = f.read(&mut buf);
                }
            }
            let _ = std::fs::remove_file(&p);
            mark("done");
        }
        _ => return Err("probe takes idle, http or file".into()),
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    Ok(())
}
