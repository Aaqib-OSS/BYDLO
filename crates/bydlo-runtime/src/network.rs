//! One application HTTP entry point. No startup tasks or implicit redirects.
pub(crate) mod counters;
use crate::{
    safety::{EngineMode, SafetyPolicy},
    storage::Settings,
};
use bydlo_core::profile::Secret;
use std::{
    collections::VecDeque,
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
}
#[derive(Clone, Copy, Debug)]
pub enum Trigger {
    User(Purpose),
    ScheduledSubscription,
    /// Hourly refresh enabled by the explicit `tg_ws::Config::refresh_domains` setting.
    ScheduledProxyDomains,
}
#[derive(Debug, PartialEq, Eq)]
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
    journal: VecDeque<Request>,
}

impl<T: Transport> Client<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            journal: VecDeque::new(),
        }
    }
    pub fn journal(&self) -> &VecDeque<Request> {
        &self.journal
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
        let host =
            bydlo_core::redaction::journal_host(url.host_str().ok_or(RequestError::InvalidUrl)?);
        if self.journal.len() >= 256 {
            self.journal.pop_front();
        }
        self.journal.push_back(Request {
            time: SystemTime::now(),
            purpose,
            host,
        });
        Ok(())
    }
}

#[derive(Debug)]
pub struct Https(ureq::Agent);
impl Client<Https> {
    pub fn online(policy: SafetyPolicy) -> Result<Self, RequestError> {
        use ureq::tls::{TlsConfig, TlsProvider};
        let process = SafetyPolicy::from_process();
        if [policy, process]
            .iter()
            .any(|p| p.is_safe_dev() || p.engine_mode() == EngineMode::Mock)
        {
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
