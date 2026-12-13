//! One application HTTP entry point. No startup tasks or implicit redirects.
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
}
#[derive(Clone, Copy, Debug)]
pub enum Trigger {
    User(Purpose),
    ScheduledSubscription,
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
        };
        let mut url = Url::parse(address).map_err(|_| RequestError::InvalidUrl)?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err(RequestError::InvalidUrl);
        }
        url.set_fragment(None);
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
        self.transport.get(&url).map(Secret::new)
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
        let mut response = self
            .0
            .get(url.as_str())
            .call()
            .map_err(|_| RequestError::Failed)?;
        if !response.status().is_success() {
            return Err(RequestError::Failed);
        }
        response
            .body_mut()
            .with_config()
            .limit(128 * 1024 * 1024)
            .read_to_vec()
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
