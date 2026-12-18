//! AmneziaWG device mode request for the helper (ADR-0011). No process starts here.
use crate::components::{Error as ComponentError, Id, Package};
use bydlo_core::{
    generate::{self, amneziawg_conf},
    profile::Secret,
    tunnel_import::WireGuard,
};
use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Component(#[from] ComponentError),
    #[error("peer endpoint could not be resolved")]
    Resolve,
    #[error(transparent)]
    Config(#[from] generate::Error),
}

/// What crosses the helper boundary: component version and canonical `.conf`.
#[allow(missing_debug_implementations)] // holds the private key (ADR-0005)
pub struct Request {
    pub version: String,
    pub config: Secret<String>,
}

/// Replace endpoint names by addresses from `resolve`, which the caller runs only after the
/// user pressed connect, then build the request the helper validates again.
pub fn request(
    wg: &mut WireGuard,
    mut resolve: impl FnMut(&str) -> Option<IpAddr>,
) -> Result<Request, Error> {
    let package = Package::current(Id::AmneziaWg)?;
    for peer in &mut wg.peers {
        if peer.endpoint.0.parse::<IpAddr>().is_err() {
            peer.endpoint.0 = resolve(&peer.endpoint.0).ok_or(Error::Resolve)?.to_string();
        }
    }
    // Fail here rather than in the helper when the profile cannot become a device.
    generate::amneziawg(wg)?;
    Ok(Request {
        version: package.version().to_owned(),
        config: amneziawg_conf(wg),
    })
}

#[cfg(all(
    test,
    any(
        windows,
        target_os = "linux",
        all(target_os = "macos", target_arch = "aarch64")
    )
))]
mod tests {
    use super::*;
    use bydlo_core::tunnel_import::wireguard;

    #[test]
    fn names_are_resolved_once_and_the_helper_input_is_canonical() {
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let mut wg = wireguard(&format!(
            "[Interface]\nPrivateKey={key}\nAddress=10.8.0.2/32\nJc=3\n[Peer]\nPublicKey={key}\n\
             Endpoint=vpn.example.org:51820\nAllowedIPs=0.0.0.0/0\n"
        ))
        .unwrap();
        let mut asked = Vec::new();
        let request = request(&mut wg, |name| {
            asked.push(name.to_owned());
            Some("203.0.113.7".parse().unwrap())
        })
        .unwrap();
        assert_eq!(asked, ["vpn.example.org"]);
        assert_eq!(request.version, "3.1.20261116");
        let conf = request.config.expose();
        assert!(conf.contains("Endpoint=203.0.113.7:51820\n") && conf.contains("Jc=3\n"));
        assert!(generate::amneziawg(&wireguard(conf).unwrap()).is_ok());
        let mut unresolved = wireguard(&conf.replace("203.0.113.7", "other.example.org")).unwrap();
        assert!(matches!(request_fails(&mut unresolved), Error::Resolve));
    }
    fn request_fails(wg: &mut WireGuard) -> Error {
        match request(wg, |_| None) {
            Err(e) => e,
            Ok(_) => panic!("expected an error"),
        }
    }
}
