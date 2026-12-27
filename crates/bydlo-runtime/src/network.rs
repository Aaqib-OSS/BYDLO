//! One application HTTP entry point. No startup tasks or implicit redirects.
#[cfg(not(target_os = "android"))]
pub(crate) mod counters;
use crate::{
    safety::{EngineMode, SafetyPolicy},
    storage::Settings,
};
use bydlo_core::profile::Secret;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::SystemTime,
};
use std::{io::Read, time::Duration};
use thiserror::Error;
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Subscription,
    UpdateCheck,
    ConnectionCheck,
    Latency,
    /// TgWsProxy CF domain list, only while `tg_ws::Config::refresh_domains` is on.
    ProxyDomains,
    Telegram,
    PeerLookup,
}
#[derive(Clone, Copy, Debug)]
pub enum Trigger {
    User(Purpose),
    ScheduledSubscription,
    /// Hourly refresh enabled by the explicit `tg_ws::Config::refresh_domains` setting.
    ScheduledProxyDomains,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub time: SystemTime,
    pub purpose: Purpose,
    pub host: String,
}
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RequestError {
    #[error("request disabled")]
    Disabled,
    #[error("expected an HTTPS URL without user information")]
    InvalidUrl,
    /// No connection, or an unusable answer where nothing else tells why.
    #[error("request failed")]
    Failed,
    #[error("the server answered with HTTP {0}")]
    Status(u16),
    #[error("the answer is too large")]
    TooLarge,
}
/// Use the network resolver before routing changes. Desktop mixed proxies already
/// use the system resolver, and tunnel files and custom documents own their endpoints.
pub(crate) fn bootstrap_host(
    profile: &bydlo_core::profile::Profile,
    device: bool,
    android: bool,
) -> Option<&str> {
    use bydlo_core::profile::Protocol;
    ((device || android)
        && !matches!(
            profile.protocol,
            Protocol::Custom { .. } | Protocol::OpenVpn | Protocol::AmneziaWg
        )
        && profile.host.parse::<std::net::IpAddr>().is_err())
    .then_some(profile.host.as_str())
}

#[test]
fn endpoint_resolution_precedes_device_routing() {
    let mut profile = bydlo_core::import::parse_link("socks://tunnel.example:1080")
        .unwrap()
        .profile;
    for android in [false, true] {
        assert_eq!(
            bootstrap_host(&profile, true, android),
            Some("tunnel.example")
        );
        assert_eq!(
            bootstrap_host(&profile, false, android),
            android.then_some("tunnel.example")
        );
    }
    profile.host = "192.0.2.1".into();
    assert_eq!(bootstrap_host(&profile, true, true), None);
    assert_eq!(bootstrap_host(&profile, true, false), None);
}

/// Pin just the generated proxy endpoint. Keep certificate and WebSocket names intact.
pub(crate) fn pin_endpoint(
    config: &Secret<String>,
    host: &str,
    ip: std::net::IpAddr,
) -> Option<Secret<String>> {
    use serde_json::{Value, json};
    let mut doc: Value = serde_json::from_str(config.expose()).ok()?;
    let out = doc["outbounds"]
        .as_array_mut()?
        .iter_mut()
        .find(|out| out["tag"] == "proxy")?;
    for path in [
        "/server",
        "/settings/vnext/0/address",
        "/settings/servers/0/address",
    ] {
        if let Some(value) = out.pointer_mut(path)
            && value.as_str() == Some(host)
        {
            *value = json!(ip);
            for (path, key) in [
                ("/tls", "server_name"),
                ("/streamSettings/tlsSettings", "serverName"),
                ("/streamSettings/realitySettings", "serverName"),
                ("/streamSettings/wsSettings", "host"),
            ] {
                if let Some(obj) = out.pointer_mut(path).and_then(Value::as_object_mut) {
                    obj.entry(key).or_insert_with(|| json!(host));
                }
            }
            if out["transport"]["type"] == "ws" && out["transport"]["headers"]["Host"].is_null() {
                out["transport"]["headers"]["Host"] = json!(host);
            }
            return Some(Secret::new(doc.to_string()));
        }
    }
    None
}

#[test]
fn pin_keeps_tls_identity() {
    use serde_json::json;
    for out in [
        json!({"tag":"proxy","server":"vpn.example","tls":{"enabled":true}}),
        json!({"tag":"proxy","settings":{"vnext":[{"address":"vpn.example"}]},"streamSettings":{"tlsSettings":{"serverName":"other.example"}}}),
    ] {
        let input = Secret::new(json!({"outbounds":[out]}).to_string());
        let pinned = pin_endpoint(&input, "vpn.example", "192.0.2.1".parse().unwrap()).unwrap();
        assert!(pinned.expose().contains("192.0.2.1"));
        assert!(pinned.expose().contains(if out.get("tls").is_some() {
            "vpn.example"
        } else {
            "other.example"
        }));
    }
}

pub trait Transport {
    /// Perform one subscription request. A redirect carries a private Location.
    fn subscription(
        &mut self,
        url: &Url,
        limit: usize,
    ) -> Result<Result<Vec<u8>, String>, RequestError> {
        self.get(url, limit).map(Ok)
    }
    fn get(&mut self, url: &Url, limit: usize) -> Result<Vec<u8>, RequestError>;
}

#[allow(missing_debug_implementations)] // A transport may retain authenticated URLs.
#[derive(Clone)]
pub struct Client<T> {
    transport: T,
    journal: RequestLog,
}

/// The UI and Telegram workers can access the log without waiting for HTTP I/O.
#[derive(Clone, Debug, Default)]
pub struct RequestLog(Arc<Mutex<Entries>>);

#[derive(Debug, Default)]
struct Entries {
    revision: u64,
    requests: VecDeque<Request>,
}

impl RequestLog {
    pub(crate) fn record(&self, purpose: Purpose, host: &str) {
        let mut entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if entries.requests.len() == 256 {
            entries.requests.pop_front();
        }
        entries.requests.push_back(Request {
            time: SystemTime::now(),
            purpose,
            host: bydlo_core::redaction::journal_host(host),
        });
        entries.revision = entries.revision.wrapping_add(1);
    }

    /// Resolve a peer only during an explicit device connection.
    #[cfg(not(target_os = "android"))]
    pub(crate) async fn peer_ip(&self, host: &str) -> Option<std::net::IpAddr> {
        crate::safety::ensure_process_allows(crate::safety::GuardedAction::StartEngine).ok()?;
        self.record(Purpose::PeerLookup, host);
        tokio::net::lookup_host((host, 0))
            .await
            .ok()?
            .next()
            .map(|addr| addr.ip())
    }

    /// Non-HTTP Telegram connections report only their destination host.
    pub fn telegram(&self, host: &str) {
        self.record(Purpose::Telegram, host);
    }

    pub fn snapshot_since(&self, revision: u64) -> Option<(u64, VecDeque<Request>)> {
        let entries = self.0.lock().unwrap_or_else(|e| e.into_inner());
        (entries.revision != revision).then(|| (entries.revision, entries.requests.clone()))
    }
}

impl<T: Transport> Client<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            journal: RequestLog::default(),
        }
    }
    pub fn request_log(&self) -> RequestLog {
        self.journal.clone()
    }
    pub fn journal(&self) -> VecDeque<Request> {
        self.journal
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .requests
            .clone()
    }
    pub fn request(
        &mut self,
        trigger: Trigger,
        settings: &Settings,
        address: &str,
        limit: usize,
    ) -> Result<Secret<Vec<u8>>, RequestError> {
        let purpose = match trigger {
            Trigger::User(p) => p,
            Trigger::ScheduledSubscription if settings.auto_update_subscriptions => {
                Purpose::Subscription
            }
            Trigger::ScheduledSubscription => return Err(RequestError::Disabled),
            Trigger::ScheduledProxyDomains => Purpose::ProxyDomains,
        };
        let mut url = Url::parse(address).map_err(|_| RequestError::InvalidUrl)?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err(RequestError::InvalidUrl);
        }
        url.set_fragment(None);
        self.record(purpose, &url)?;
        if purpose != Purpose::Subscription {
            return self.transport.get(&url, limit).map(Secret::new);
        }
        for hop in 0..=3 {
            match self.transport.subscription(&url, limit)? {
                Ok(data) => return Ok(Secret::new(data)),
                Err(location)
                    if hop < 3 && !location.trim().is_empty() && location.len() <= 8192 =>
                {
                    url = url.join(&location).map_err(|_| RequestError::InvalidUrl)?;
                    if url.scheme() != "https"
                        || !url.username().is_empty()
                        || url.password().is_some()
                    {
                        return Err(RequestError::InvalidUrl);
                    }
                    url.set_fragment(None);
                    self.record(purpose, &url)?;
                }
                Err(_) => return Err(RequestError::Failed),
            }
        }
        Err(RequestError::Failed)
    }
    fn record(&mut self, purpose: Purpose, url: &Url) -> Result<(), RequestError> {
        self.journal
            .record(purpose, url.host_str().ok_or(RequestError::InvalidUrl)?);
        Ok(())
    }
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Https {
    #[cfg(target_os = "android")]
    proxy: Option<reqwest::blocking::Client>,
    #[cfg(not(target_os = "android"))]
    client: reqwest::blocking::Client,
}
#[cfg(any(test, target_os = "android"))]
pub(crate) fn android_peer(policy: SafetyPolicy, host: &str) -> Option<std::net::IpAddr> {
    use std::net::ToSocketAddrs;
    policy
        .with_process()
        .ensure_allowed(crate::safety::GuardedAction::StartEngine)
        .ok()?;
    #[cfg(target_os = "android")]
    Client::online(policy)
        .ok()?
        .request_log()
        .record(Purpose::PeerLookup, host);
    (host, 0)
        .to_socket_addrs()
        .ok()?
        .next()
        .map(|addr| addr.ip())
}

#[cfg(target_os = "android")]
fn android_client(port: u16) -> Result<reqwest::blocking::Client, RequestError> {
    let route = crate::vpn::request_proxy(port).ok_or(RequestError::Failed)?;
    let roots = crate::tg_ws::android::certificates().map_err(|_| RequestError::Failed)?;
    let builder = reqwest::blocking::Client::builder()
        .no_proxy()
        .proxy(route)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("BYDLO/", env!("CARGO_PKG_VERSION")))
        .tls_built_in_root_certs(false);
    roots
        .iter()
        .filter_map(|c| reqwest::Certificate::from_der(c).ok())
        .fold(builder, |b, c| b.add_root_certificate(c))
        .build()
        .map_err(|_| RequestError::Failed)
}

// An unavailable engine must never turn a routed request into a direct one.
#[cfg(any(test, target_os = "android"))]
fn android_request<T, R>(
    route: Option<&T>,
    active: bool,
    direct: impl FnOnce() -> Result<R, RequestError>,
    routed: impl FnOnce(&T) -> Result<R, RequestError>,
) -> Result<R, RequestError> {
    match route {
        Some(proxy) => routed(proxy),
        None if active => Err(RequestError::Failed),
        None => direct(),
    }
}

#[test]
fn android_checks_and_subscriptions_never_retry_a_failed_route_directly() {
    for (direct, engine) in [(204, 503), (503, 204)] {
        let probe = android_request(Some(&engine), true, || Ok(direct), |status| Ok(*status));
        assert_eq!(probe, Ok(engine));
        let feed = android_request(
            Some(&engine),
            true,
            || Ok(direct),
            |status| {
                if *status == 204 {
                    Ok(*status)
                } else {
                    Err(RequestError::Failed)
                }
            },
        );
        assert_eq!(feed.is_ok(), engine == 204);
    }
    assert_eq!(
        android_request(None::<&u16>, true, || Ok(204), |_| Ok(204)),
        Err(RequestError::Failed)
    );
    assert_eq!(
        android_request(None::<&u16>, false, || Ok(204), |_| Ok(503)),
        Ok(204)
    );
}

impl Client<Https> {
    /// Configure only the worker's clone. Never fall back to a direct connection.
    pub fn use_local_proxy(&mut self, port: u16) -> Result<(), RequestError> {
        if port == 0 {
            return Err(RequestError::Failed);
        }
        #[cfg(not(target_os = "android"))]
        {
            let route = reqwest::Proxy::https(format!("http://127.0.0.1:{port}"))
                .map_err(|_| RequestError::Failed)?;
            self.transport.client = reqwest::blocking::Client::builder()
                .no_proxy()
                .proxy(route)
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .user_agent(concat!("BYDLO/", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|_| RequestError::Failed)?;
        }
        #[cfg(target_os = "android")]
        {
            self.transport.proxy = Some(android_client(port)?);
        }
        Ok(())
    }

    pub fn online(policy: SafetyPolicy) -> Result<Self, RequestError> {
        let policy = policy.with_process();
        if policy.is_safe_dev() || policy.engine_mode() == EngineMode::Mock {
            return Err(RequestError::Disabled);
        }
        #[cfg(not(target_os = "android"))]
        let client = reqwest::blocking::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("BYDLO/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|_| RequestError::Failed)?;
        #[cfg_attr(not(target_os = "android"), allow(unused_mut))]
        let mut client = Self::new(Https {
            #[cfg(target_os = "android")]
            proxy: None,
            #[cfg(not(target_os = "android"))]
            client,
        });
        #[cfg(target_os = "android")]
        {
            // TgWsProxy outlives the window, and the next window shows the same journal.
            static JOURNAL: std::sync::OnceLock<RequestLog> = std::sync::OnceLock::new();
            client.journal = JOURNAL.get_or_init(RequestLog::default).clone();
        }
        Ok(client)
    }
}
pub const CHECK_LIMIT: Duration = Duration::from_secs(8);

#[cfg(any(target_os = "android", test))]
fn remaining_check_time(elapsed: Duration) -> Option<Duration> {
    CHECK_LIMIT
        .checked_sub(elapsed)
        .filter(|time| !time.is_zero())
}

#[test]
fn android_probe_includes_setup_and_rejects_late_results() {
    let seconds = Duration::from_secs;
    assert_eq!(remaining_check_time(seconds(3)), Some(seconds(5)));
    assert_eq!(remaining_check_time(seconds(8)), None);
    assert_eq!(remaining_check_time(seconds(9)), None);
}

/// Called only on a background worker following a manual Android connection.
#[cfg(target_os = "android")]
pub fn check_android(proxy: u16, started: std::time::Instant) -> bool {
    // Bound workers even if a platform call stalls beyond the UI deadline.
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let Ok(_permit) = SLOTS.try_acquire() else {
        return false;
    };
    if remaining_check_time(started.elapsed()).is_none() {
        return false;
    }
    let Ok(mut client) = Client::online(SafetyPolicy::from_process()) else {
        return false;
    };
    client
        .journal
        .record(Purpose::ConnectionCheck, "cp.cloudflare.com");
    if client.use_local_proxy(proxy).is_err() {
        return false;
    }
    let Some(timeout) = remaining_check_time(started.elapsed()) else {
        return false;
    };
    android_request(
        client.transport.proxy.as_ref(),
        true,
        || Err(RequestError::Failed),
        |route| {
            route
                .get("https://cp.cloudflare.com/generate_204")
                .timeout(timeout)
                .send()
                .map(|response| response.status().as_u16())
                .map_err(|_| RequestError::Failed)
        },
    ) == Ok(204)
        && remaining_check_time(started.elapsed()).is_some()
}

/// One explicit desktop connection check, through the mixed loopback port or active TUN.
#[cfg(not(target_os = "android"))]
pub(crate) async fn check_connection(
    policy: SafetyPolicy,
    log: &RequestLog,
    proxy: Option<u16>,
) -> bool {
    let policy = policy.with_process();
    if policy.is_safe_dev() || policy.engine_mode() == EngineMode::Mock {
        return false;
    }
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .timeout(CHECK_LIMIT)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(port) = proxy {
        let Ok(route) = reqwest::Proxy::https(format!("http://127.0.0.1:{port}")) else {
            return false;
        };
        builder = builder.proxy(route);
    }
    let Ok(client) = builder.build() else {
        return false;
    };
    log.record(Purpose::ConnectionCheck, "cp.cloudflare.com");
    client
        .get("https://cp.cloudflare.com/generate_204")
        .send()
        .await
        .is_ok_and(|r| r.status().as_u16() == 204)
}

fn subscription_response(
    client: &reqwest::blocking::Client,
    url: &Url,
    limit: usize,
) -> Result<(u16, Vec<u8>), RequestError> {
    let response = client
        .get(url.clone())
        .timeout(Duration::from_secs(60))
        .send()
        .map_err(|_| RequestError::Failed)?;
    let status = response.status().as_u16();
    let body = if complete_response(status) {
        read_body(response, limit)?
    } else {
        response
            .headers()
            .get("location")
            .map(|v| v.as_bytes().to_vec())
            .unwrap_or_default()
    };
    Ok((status, body))
}

impl Transport for Https {
    fn subscription(
        &mut self,
        url: &Url,
        limit: usize,
    ) -> Result<Result<Vec<u8>, String>, RequestError> {
        #[cfg(not(target_os = "android"))]
        let (status, body) = subscription_response(&self.client, url, limit)?;
        #[cfg(target_os = "android")]
        let (status, body) = {
            use crate::vpn::{self, Status};
            // Scheduled refreshes have no window-supplied port. Resolve it here too.
            let active = !matches!(vpn::status(), Status::Idle | Status::Failed(_))
                && vpn::byedpi().is_none();
            let live = if active && self.proxy.is_none() {
                vpn::request_port().map(android_client).transpose()?
            } else {
                None
            };
            android_request(
                self.proxy.as_ref().or(live.as_ref()),
                active,
                || {
                    bydlo_platform::android::https_get(url.as_str(), limit, None)
                        .map_err(|_| RequestError::Failed)
                },
                |client| subscription_response(client, url, limit),
            )?
        };
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            return String::from_utf8(body)
                .map(Err)
                .map_err(|_| RequestError::InvalidUrl);
        }
        checked(status, body, limit).map(Ok)
    }

    #[cfg(target_os = "android")]
    fn get(&mut self, url: &Url, limit: usize) -> Result<Vec<u8>, RequestError> {
        let (status, body) = bydlo_platform::android::https_get(url.as_str(), limit, None)
            .map_err(|_| RequestError::Failed)?;
        checked(status, body, limit)
    }

    #[cfg(not(target_os = "android"))]
    /// Redirects are never followed: a 3xx response is a failure.
    fn get(&mut self, url: &Url, limit: usize) -> Result<Vec<u8>, RequestError> {
        let response = self
            .client
            .get(url.clone())
            .timeout(Duration::from_secs(60))
            .send()
            .map_err(|_| RequestError::Failed)?;
        let status = response.status();
        // The body of an error is of no use.
        let body = if complete_response(status.as_u16()) {
            read_body(response, limit)?
        } else {
            Vec::new()
        };
        checked(status.as_u16(), body, limit)
    }
}

// No client requests ranges. A fragment can look like a valid shorter subscription.
fn complete_response(status: u16) -> bool {
    (200..300).contains(&status) && status != 206
}

pub(crate) fn checked(status: u16, body: Vec<u8>, limit: usize) -> Result<Vec<u8>, RequestError> {
    if !complete_response(status) {
        return Err(RequestError::Status(status));
    }
    if body.len() > limit {
        return Err(RequestError::TooLarge);
    }
    Ok(body)
}

/// At most one byte more than `limit`.
fn read_body(response: impl Read, limit: usize) -> Result<Vec<u8>, RequestError> {
    // Read one extra byte to reject oversized bodies even without Content-Length.
    let mut bytes = Vec::new();
    response
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| RequestError::Failed)?;
    Ok(bytes)
}

/// In-memory transport for tests and Mock Mode.
#[derive(Debug)]
pub struct MockTransport;
impl Transport for MockTransport {
    fn get(&mut self, _: &Url, _: usize) -> Result<Vec<u8>, RequestError> {
        Ok(Vec::new())
    }
}

#[cfg(all(test, not(target_os = "android")))]
mod tests {
    use super::*;

    #[test]
    fn response_stops_at_first_excess_byte() {
        const LIMIT: usize = 64 * 1024;
        let body = vec![0; LIMIT];
        assert_eq!(read_body(body.as_slice(), LIMIT).unwrap(), body);
        let mut stream = std::io::repeat(0).take(4 * LIMIT as u64);
        let excess = read_body(&mut stream, LIMIT).unwrap();
        assert_eq!(stream.limit(), 3 * LIMIT as u64 - 1);
        assert_eq!(checked(200, excess, LIMIT), Err(RequestError::TooLarge));
        assert_eq!(checked(204, Vec::new(), LIMIT), Ok(Vec::new()));
        // Redirects are not followed.
        for status in [206, 302, 404, 503] {
            assert_eq!(
                checked(status, vec![0; 9], 1),
                Err(RequestError::Status(status))
            );
        }
    }
}

#[test]
fn subscription_redirects_log_only_accepted_hosts() {
    struct Redirect(&'static str);
    impl Transport for Redirect {
        fn get(&mut self, _: &Url, _: usize) -> Result<Vec<u8>, RequestError> {
            unreachable!()
        }
        fn subscription(
            &mut self,
            url: &Url,
            _: usize,
        ) -> Result<Result<Vec<u8>, String>, RequestError> {
            if url.host_str() == Some("next.example") {
                assert_eq!(url.fragment(), None);
                Ok(Ok(vec![1]))
            } else {
                Ok(Err(self.0.into()))
            }
        }
    }
    for (location, count, ok) in [
        ("https://next.example/key#secret", 2, true),
        ("http://next.example", 1, false),
        ("https://user@next.example", 1, false),
        ("/loop", 4, false),
    ] {
        let mut client = Client::new(Redirect(location));
        let result = client.request(
            Trigger::User(Purpose::Subscription),
            &Settings::default(),
            "https://start.example/private",
            1024,
        );
        assert_eq!(result.is_ok(), ok);
        assert_eq!(client.journal().len(), count);
        assert!(
            client
                .journal()
                .iter()
                .all(|e| matches!(e.host.as_str(), "start.example" | "next.example"))
        );
    }
}
