//! One application HTTP entry point. No startup tasks or implicit redirects.
pub(crate) mod counters;
use crate::{
    safety::{EngineMode, SafetyPolicy},
    storage::Settings,
};
use bydlo_core::profile::Secret;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use thiserror::Error;
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Subscription,
    Component,
    UpdateCheck,
    ConnectionCheck,
    Latency,
    /// TgWsProxy CF domain list, only while `tg_ws::Config::refresh_domains` is on.
    ProxyDomains,
    Telegram,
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
    #[error("request failed")]
    Failed,
}
pub trait Transport {
    fn get(&mut self, url: &Url) -> Result<Vec<u8>, RequestError>;
    fn component(&mut self, url: &Url) -> Result<ComponentResponse, RequestError> {
        self.get(url).map(ComponentResponse::Bytes)
    }
}

#[allow(missing_debug_implementations)] // A redirect may contain a signed URL.
pub enum ComponentResponse {
    Bytes(Vec<u8>),
    Redirect(Url),
}

#[allow(missing_debug_implementations)] // A transport may retain authenticated URLs.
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
    fn record(&self, purpose: Purpose, host: &str) {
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
        if purpose == Purpose::Component && url.host_str() == Some("github.com") {
            match self.transport.component(&url)? {
                ComponentResponse::Bytes(bytes) => return Ok(Secret::new(bytes)),
                ComponentResponse::Redirect(next) => {
                    if next.scheme() != "https"
                        || next.host_str() != Some("release-assets.githubusercontent.com")
                        || next.port().is_some()
                        || !next.username().is_empty()
                        || next.password().is_some()
                    {
                        return Err(RequestError::InvalidUrl);
                    }
                    url = next;
                    self.record(purpose, &url)?;
                }
            }
        }
        self.transport.get(&url).map(Secret::new)
    }
    fn record(&mut self, purpose: Purpose, url: &Url) -> Result<(), RequestError> {
        self.journal
            .record(purpose, url.host_str().ok_or(RequestError::InvalidUrl)?);
        Ok(())
    }
}

#[derive(Debug)]
pub struct Https(ureq::Agent);
impl Client<Https> {
    pub fn online(policy: SafetyPolicy) -> Result<Self, RequestError> {
        use ureq::tls::{TlsConfig, TlsProvider};
        let policy = policy.with_process();
        if policy.is_safe_dev() || policy.engine_mode() == EngineMode::Mock {
            return Err(RequestError::Disabled);
        }
        let config = ureq::Agent::config_builder()
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::NativeTls)
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .https_only(true)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(60)))
            .build();
        Ok(Self::new(Https(config.into())))
    }
}
impl Transport for Https {
    fn get(&mut self, url: &Url) -> Result<Vec<u8>, RequestError> {
        match self.component(url)? {
            ComponentResponse::Bytes(bytes) => Ok(bytes),
            ComponentResponse::Redirect(_) => Err(RequestError::Failed),
        }
    }
    fn component(&mut self, url: &Url) -> Result<ComponentResponse, RequestError> {
        let mut response = self
            .0
            .get(url.as_str())
            .call()
            .map_err(|_| RequestError::Failed)?;
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            let location = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or(RequestError::Failed)?;
            return Url::parse(location)
                .map(ComponentResponse::Redirect)
                .map_err(|_| RequestError::InvalidUrl);
        }
        if !response.status().is_success() {
            return Err(RequestError::Failed);
        }
        response
            .body_mut()
            .with_config()
            .limit(128 * 1024 * 1024)
            .read_to_vec()
            .map(ComponentResponse::Bytes)
            .map_err(|_| RequestError::Failed)
    }
}

/// All prototype requests remain in memory.
#[derive(Debug)]
pub struct MockTransport;
impl Transport for MockTransport {
    fn get(&mut self, _: &Url) -> Result<Vec<u8>, RequestError> {
        Ok(Vec::new())
    }
}
