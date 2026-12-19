//! The listener: filter, cap, then hand the connection to hyper.

use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;

use super::Shared;
use std::sync::atomic::Ordering;

use super::budget::{Admit, CONN_TIMEOUT, HEADER_TIMEOUT, admit};

pub async fn serve(listener: TcpListener, shared: Arc<Shared>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => {
                // Out of file descriptors and the like: back off instead of spinning.
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let ip = peer.ip().to_canonical();
        // Not configured, outside the LAN, or over a cap: close without a word.
        let Some(live) = shared.live() else {
            continue;
        };
        match admit(live.internet, ip, &shared.gateways) {
            Admit::Yes => {}
            Admit::Outside => continue,
            Admit::Hidden => {
                if shared.hidden.fetch_add(1, Ordering::Relaxed) == 0 {
                    super::log(
                        "warn",
                        "decoy.hidden",
                        "a client came through the container's gateway, so its real address is hidden; LAN-only can't be enforced and these connections are refused",
                    );
                }
                continue;
            }
        }
        let Some(slot) = shared.limits.enter(ip) else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let shared = shared.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req| super::faces::handle(shared.clone(), ip, req));
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .max_buf_size(8192)
                .max_headers(64)
                .serve_connection(TokioIo::new(stream), svc);
            let _ = tokio::time::timeout(CONN_TIMEOUT, conn).await;
            drop(slot);
        });
    }
}
