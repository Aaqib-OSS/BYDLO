//! Network plans for the two native VPN engines. Neither engine installs routes.
//! The policy mark on transport sockets keeps peer traffic on the original path,
//! including after roaming, without editing a single route in the main table.
use super::{Environment, POLICY};
use crate::{
    awg,
    linux_net::{self, Address, Cidr, Net, Route},
};
use bydlo_core::{
    generate::{self, Prefix},
    profile::Secret,
    tunnel_import,
};
use bydlo_ipc::Refusal;
use std::{
    io::{self, BufRead, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

fn cidr(p: Prefix) -> Cidr {
    Cidr {
        addr: p.ip,
        prefix: p.bits,
    }
}

fn settings(
    link: &str,
    env: Environment,
    addresses: Vec<Prefix>,
    routes: Vec<Prefix>,
    dns: Vec<IpAddr>,
) -> io::Result<Vec<Net>> {
    let enabled = |ip: IpAddr| ip.is_ipv4() || env.ipv6;
    let mut nets = Vec::new();
    for p in addresses.into_iter().filter(|p| enabled(p.ip)) {
        if p.ip.is_unspecified() || p.ip.is_multicast() || p.ip.is_loopback() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        nets.push(Net::Address(Address {
            link: link.into(),
            cidr: cidr(p),
            present: true,
        }));
    }
    if nets.is_empty() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut families = Vec::new();
    for p in routes.into_iter().filter(|p| enabled(p.ip)) {
        let destination = cidr(p.network());
        if !families.contains(&destination.family()) {
            families.push(destination.family());
        }
        let route = Net::Route(Route {
            table: POLICY.table,
            destination,
            link: link.into(),
            present: true,
        });
        if !nets.contains(&route) {
            nets.push(route);
        }
    }
    // Only the rules: the route set above follows AllowedIPs or OpenVPN's plan.
    nets.extend(
        linux_net::full_tunnel(link, POLICY, &families)
            .into_iter()
            .filter(|n| matches!(n, Net::Rule(_))),
    );
    let servers: Vec<_> = dns.into_iter().filter(|ip| enabled(*ip)).collect();
    if !servers.is_empty() {
        nets.extend(linux_net::dns(env.dns, link, &servers));
    }
    Ok(nets)
}

pub(super) fn amnezia(
    text: &str,
    link: &str,
    env: Environment,
) -> Result<(Secret<String>, Vec<Net>), Refusal> {
    let wg = tunnel_import::wireguard(text).map_err(|_| Refusal::InvalidConfig)?;
    let device = generate::amneziawg(&wg).map_err(|_| Refusal::InvalidConfig)?;
    if device.endpoints.is_empty() || device.routes.is_empty() {
        return Err(Refusal::InvalidConfig);
    }
    let body = Secret::new(format!("fwmark={}\n{}", POLICY.mark, device.uapi.expose()));
    let nets = settings(link, env, device.addresses, device.routes, device.dns)
        .map_err(|_| Refusal::InvalidConfig)?;
    if !nets.iter().any(|n| matches!(n, Net::Route(_))) {
        return Err(Refusal::InvalidConfig);
    }
    Ok((awg::set_request(&body), nets))
}

pub(super) fn openvpn(text: &str) -> Result<Secret<String>, Refusal> {
    let profile = bydlo_core::openvpn::parse(text).map_err(|_| Refusal::InvalidConfig)?;
    if profile.needs_credentials() {
        return Err(Refusal::InvalidConfig);
    }
    Ok(profile.render())
}

const BAD: io::ErrorKind = io::ErrorKind::InvalidData;

/// Parse a management-client transcript from the authenticated child. Ignore
/// unrelated environment variables (including credentials); never log input.
pub fn management(
    input: &mut impl BufRead,
    link: &str,
    env: Environment,
    full: bool,
) -> io::Result<Vec<Net>> {
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let mut routes = std::collections::BTreeMap::new();
    let mut masks = std::collections::BTreeMap::new();
    let mut v6_routes = Vec::new();
    let mut up = false;
    let mut done = false;
    let mut line = Vec::new();
    for _ in 0..1024 {
        line.clear();
        input.by_ref().take(8192).read_until(b'\n', &mut line)?;
        let bytes = line.strip_suffix(b"\n").ok_or(BAD)?;
        let line = std::str::from_utf8(bytes)
            .map_err(|_| BAD)?
            .trim_end_matches('\r');
        if [">PASSWORD:", ">FATAL:", "ERROR:", ">UPDOWN:DOWN"]
            .iter()
            .any(|prefix| line.starts_with(prefix))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if line == ">UPDOWN:UP" {
            if up {
                return Err(BAD.into());
            }
            up = true;
        } else if let Some(value) = line.strip_prefix(">UPDOWN:ENV,") {
            if !up || done {
                return Err(BAD.into());
            }
            if value == "END" {
                done = true;
                continue;
            }
            let (key, value) = value.split_once('=').ok_or(BAD)?;
            if key == "ifconfig_local" {
                addresses.push(Prefix::host(IpAddr::V4(value.parse().map_err(|_| BAD)?)));
            } else if key == "ifconfig_ipv6_local" {
                addresses.push(Prefix::host(IpAddr::V6(value.parse().map_err(|_| BAD)?)));
            } else if key.starts_with("foreign_option_") {
                let fields: Vec<_> = value.split_ascii_whitespace().collect();
                if let ["dhcp-option", "DNS" | "DNS6", ip] = fields.as_slice() {
                    let ip = ip.parse::<IpAddr>().map_err(|_| BAD)?;
                    if !dns.contains(&ip) {
                        dns.push(ip);
                    }
                }
            } else if let Some(i) = key.strip_prefix("route_network_") {
                routes.insert(i.to_owned(), value.parse::<Ipv4Addr>().map_err(|_| BAD)?);
            } else if let Some(i) = key.strip_prefix("route_netmask_") {
                masks.insert(i.to_owned(), value.parse::<Ipv4Addr>().map_err(|_| BAD)?);
            } else if key.starts_with("route_ipv6_network_") {
                let (ip, bits) = value.split_once('/').ok_or(BAD)?;
                let bits = bits.parse::<u8>().map_err(|_| BAD)?;
                if bits > 128 {
                    return Err(BAD.into());
                }
                v6_routes.push(Prefix {
                    ip: IpAddr::V6(ip.parse().map_err(|_| BAD)?),
                    bits,
                });
            }
        } else if let Some(state) = line.strip_prefix(">STATE:") {
            let mut fields = state.split(',');
            fields.next().ok_or(BAD)?.parse::<u64>().map_err(|_| BAD)?;
            match (fields.next(), fields.next()) {
                (Some("EXITING" | "RECONNECTING"), _) => {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                (Some("CONNECTED"), Some("SUCCESS")) if done => {
                    let mut destinations = v6_routes;
                    for (index, ip) in routes {
                        let mask = u32::from(*masks.get(&index).ok_or(BAD)?);
                        let bits = mask.leading_ones();
                        if mask.count_ones() != bits {
                            return Err(BAD.into());
                        }
                        destinations.push(Prefix {
                            ip: ip.into(),
                            bits: bits as u8,
                        });
                    }
                    if full {
                        for p in &addresses {
                            let ip = match p.ip {
                                IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
                                IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
                            };
                            destinations.push(Prefix { ip, bits: 0 });
                        }
                    }
                    if destinations.len() > 256 || dns.len() > 16 || addresses.len() > 2 {
                        return Err(BAD.into());
                    }
                    return settings(link, env, addresses, destinations, dns);
                }
                _ => {}
            }
        }
    }
    Err(BAD.into())
}
