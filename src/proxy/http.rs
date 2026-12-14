//! HTTP/1 proxy with a MASQUE-only upstream connector. Hyper keeps any
//! already-buffered bytes when CONNECT switches protocols.
use super::{invalid_target, Credentials, Dialer, Stream};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty};
use hyper::{
    body::Incoming,
    header::{self, HeaderMap, HeaderName, HeaderValue},
    http::uri::Authority,
    server::conn::http1,
    service::service_fn,
    upgrade::OnUpgrade,
    Method, Request, Response, StatusCode, Uri,
};
use hyper_util::{
    client::legacy::{
        connect::{Connected, Connection},
        Client,
    },
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use std::{
    convert::Infallible,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{io::copy_bidirectional, net::TcpStream, sync::mpsc, time::timeout};
use tower_service::Service;

type Body = UnsyncBoxBody<Bytes, hyper::Error>;
type Upgrade = (OnUpgrade, Stream);
pub(super) type Forwarder = Client<Dialer, Incoming>;

impl Connection for Stream {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

fn target(authority: &Authority, default: u16) -> io::Result<(&str, u16)> {
    let raw = authority.host();
    let host = raw
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(raw);
    if host.is_empty() || authority.as_str().contains('@') {
        return Err(invalid_target());
    }
    let port = match authority.port_u16() {
        Some(0) => return Err(invalid_target()),
        Some(n) => n,
        None if raw.len() == authority.as_str().len() => default,
        None => return Err(invalid_target()),
    };
    Ok((host, port))
}

impl Service<Uri> for Dialer {
    type Response = TokioIo<Stream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, uri: Uri) -> Self::Future {
        let dialer = self.clone();
        Box::pin(async move {
            let (host, port) = target(uri.authority().ok_or_else(invalid_target)?, 80)?;
            dialer.connect(host, port).await.map(TokioIo::new)
        })
    }
}

pub(super) fn forwarder(dialer: Dialer) -> Forwarder {
    Client::builder(TokioExecutor::new())
        // Host cardinality is unbounded. Retaining even one idle stream
        // per origin would bypass the listener limit. The underlying H3
        // session and the front-end keep-alive connection are still reused.
        .pool_max_idle_per_host(0)
        .retry_canceled_requests(false)
        .build(dialer)
}

fn authorized(auth: &Credentials, headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::PROXY_AUTHORIZATION).iter();
    let Some((kind, blob)) = values
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.split_once(' '))
    else {
        return false;
    };
    if values.next().is_some() || !kind.eq_ignore_ascii_case("basic") || blob.len() > 684 {
        return false;
    }
    let Ok(decoded) = STANDARD.decode(blob) else {
        return false;
    };
    let Some(ix) = decoded.iter().position(|&c| c == b':') else {
        return false;
    };
    auth.verify(&decoded[..ix], &decoded[ix + 1..])
}

fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<HeaderName> = ["connection", "proxy-connection"]
        .into_iter()
        .flat_map(|key| headers.get_all(key).iter())
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "transfer-encoding",
    ] {
        headers.remove(name);
    }
}

// Hyper wraps connector errors for plain requests. Both request paths
// must preserve the distinction between a busy driver and a failed dial.
fn gateway_status(mut error: &(dyn std::error::Error + 'static)) -> StatusCode {
    loop {
        if let Some(e) = error.downcast_ref::<io::Error>() {
            if e.kind() == io::ErrorKind::WouldBlock {
                return StatusCode::SERVICE_UNAVAILABLE;
            }
        }
        let Some(source) = error.source() else {
            return StatusCode::BAD_GATEWAY;
        };
        error = source;
    }
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(
        Empty::new()
            .map_err(|never: Infallible| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    response
}

async fn request(
    mut req: Request<Incoming>,
    dialer: &Dialer,
    forward: &Forwarder,
    upgrade: &mpsc::Sender<Upgrade>,
) -> Response<Body> {
    if dialer
        .cfg
        .auth
        .as_ref()
        .is_some_and(|auth| !authorized(auth, req.headers()))
    {
        let mut response = empty(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        response.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"usque-rs\""),
        );
        return response;
    }
    let Some(authority) = req.uri().authority() else {
        return empty(StatusCode::BAD_REQUEST);
    };
    if req.method() == Method::CONNECT {
        if req.uri().scheme().is_some() || req.uri().path_and_query().is_some() {
            return empty(StatusCode::BAD_REQUEST);
        }
        let Ok((host, port)) = target(authority, 443) else {
            return empty(StatusCode::BAD_REQUEST);
        };
        let stream = match dialer.connect(host, port).await {
            Ok(stream) => stream,
            Err(error) => return empty(gateway_status(&error)),
        };
        let on_upgrade = hyper::upgrade::on(&mut req);
        if upgrade.try_send((on_upgrade, stream)).is_err() {
            return empty(StatusCode::SERVICE_UNAVAILABLE);
        }
        return empty(StatusCode::OK);
    }
    if req.uri().scheme_str() != Some("http") || target(authority, 80).is_err() {
        return empty(StatusCode::BAD_REQUEST);
    }
    let Ok(host) = HeaderValue::from_str(authority.as_str()) else {
        return empty(StatusCode::BAD_REQUEST);
    };
    strip_hop_headers(req.headers_mut());
    req.headers_mut().insert(header::HOST, host);
    match timeout(Duration::from_secs(90), forward.request(req)).await {
        Ok(Ok(mut response)) => {
            strip_hop_headers(response.headers_mut());
            response.map(BodyExt::boxed_unsync)
        }
        Ok(Err(error)) => empty(gateway_status(&error)),
        Err(_) => empty(StatusCode::GATEWAY_TIMEOUT),
    }
}

pub(super) async fn handle(
    socket: TcpStream,
    dialer: Dialer,
    forward: Forwarder,
) -> anyhow::Result<()> {
    let (tx, mut rx) = mpsc::channel(1);
    let service =
        service_fn(|req| async { Ok::<_, Infallible>(request(req, &dialer, &forward, &tx).await) });
    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .max_buf_size(64 * 1024)
        .serve_connection(TokioIo::new(socket), service)
        .with_upgrades()
        .await?;
    if let Ok((upgrade, mut remote)) = rx.try_recv() {
        let mut local = TokioIo::new(upgrade.await?);
        copy_bidirectional(&mut local, &mut remote).await?;
    }
    Ok(())
}
