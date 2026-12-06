//! Source-scoped DNS and IPv6 settings for Mihomo.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;

const DEFAULT_DNS_SERVER: &str = "https://1.1.1.1/dns-query";

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkOptions {
    pub doh: bool,
    #[serde(rename = "dnsServers", skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<bool>,
    /// Read old source and account snapshots, but never persist or apply interface binding.
    #[serde(skip_serializing)]
    pub interface: String,
    /// Explicit opt-in; the legacy `interface` field must never activate this policy.
    #[serde(rename = "egressInterface", skip_serializing_if = "Option::is_none")]
    pub egress_interface: Option<String>,
}
impl NetworkOptions {
    pub fn validate(&self) -> Result<(), String> {
        let n = &self.interface;
        if n.len() > 128
            || n.chars()
                .any(|c| c.is_control() || ['/', '\\', '"', '\''].contains(&c))
            || n.trim() != n
        {
            return Err("PROXY_NETWORK_INVALID".into());
        }
        if self
            .dns_servers
            .iter()
            .any(|server| !valid_dns_server(server))
        {
            return Err("PROXY_DNS_INVALID".into());
        }
        if let Some(interface) = &self.egress_interface {
            if !interface.strip_prefix("en").is_some_and(|number| {
                !number.is_empty()
                    && number.len() <= 6
                    && number.bytes().all(|b| b.is_ascii_digit())
            }) {
                return Err("PROXY_EGRESS_INTERFACE_INVALID".into());
            }
            if !self.doh
                || self.dns_servers.is_empty()
                || !self
                    .dns_servers
                    .iter()
                    .all(|server| physical_resolver(server))
            {
                return Err("PROXY_EGRESS_DNS_REQUIRED".into());
            }
        }
        Ok(())
    }
    pub fn apply(&self, config: &mut Value) -> Result<(), String> {
        self.validate()?;
        if let Some(interface) = &self.egress_interface {
            verify_interface(interface)?;
            validate_physical_route(config)?;
            config["interface-name"] = json!(interface);
            if let Some(groups) = config["proxy-groups"].as_array_mut() {
                for group in groups {
                    group["empty-fallback"] = json!("REJECT");
                }
            }
        }
        if self.doh {
            // No listener, fake-IP, route hijacking or system DNS changes.
            let servers: Vec<&str> = if self.dns_servers.is_empty() {
                vec![DEFAULT_DNS_SERVER]
            } else {
                self.dns_servers.iter().map(String::as_str).collect()
            };
            config["dns"] = json!({"enable":true,"ipv6":self.ipv6.unwrap_or_else(|| ipv6_default(config)),
                "enhanced-mode":"redir-host","respect-rules":false,
                "default-nameserver":if self.egress_interface.is_some() { servers.clone() } else { vec!["system"] },
                "nameserver":servers,
                "proxy-server-nameserver":servers,
                "fallback":[],"fallback-filter":{"geoip":false}});
        }
        if let Some(ipv6) = self.ipv6 {
            config["ipv6"] = json!(ipv6);
            if let Some(dns) = config.get_mut("dns").and_then(Value::as_object_mut) {
                dns.insert("ipv6".into(), json!(ipv6));
            }
        }
        Ok(())
    }
}

fn verify_interface(name: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let interface =
            std::ffi::CString::new(name).map_err(|_| "PROXY_EGRESS_INTERFACE_INVALID")?;
        if unsafe { libc::if_nametoindex(interface.as_ptr()) } != 0 {
            return Ok(());
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = name;
    Err("PROXY_EGRESS_INTERFACE_UNAVAILABLE".into())
}

fn physical_resolver(server: &str) -> bool {
    let base = if server.contains("://") {
        server.to_owned()
    } else {
        format!("udp://{server}")
    };
    url::Url::parse(&base).is_ok_and(|url| {
        let path_ok = match url.scheme() {
            "https" => url.path() == "/dns-query",
            "tcp" | "udp" => url.path().is_empty(),
            _ => false,
        };
        path_ok
            && url.query().is_none()
            && url.fragment().is_none()
            && url
                .host_str()
                .and_then(|value| value.parse::<std::net::Ipv4Addr>().ok())
                .is_some_and(|ip| {
                    !ip.is_loopback()
                        && !ip.is_link_local()
                        && !ip.is_multicast()
                        && !ip.is_unspecified()
                        && !ip.is_broadcast()
                })
    })
}

// Opt-in must not permit an imported ruleset or a group to bypass the selected exit.
fn validate_physical_route(config: &Value) -> Result<(), String> {
    let invalid = || "PROXY_EGRESS_UNSAFE_ROUTE".to_owned();
    let rules = config["rules"]
        .as_array()
        .filter(|rules| rules.len() == 1)
        .ok_or_else(invalid)?;
    let entry = rules[0]
        .as_str()
        .and_then(|rule| rule.strip_prefix("MATCH,"))
        .ok_or_else(invalid)?;
    if config["mode"] != "rule" {
        return Err(invalid());
    }
    let mut targets = vec![(entry, Vec::new())];
    let mut budget = 4096;
    while let Some((name, mut chain)) = targets.pop() {
        budget -= 1;
        if budget == 0
            || chain.contains(&name)
            || chain.len() >= 32
            || matches!(
                name.to_ascii_uppercase().as_str(),
                "DIRECT" | "PASS" | "PASS-RULE" | "COMPATIBLE"
            )
        {
            return Err(invalid());
        }
        chain.push(name);
        let find = |key: &str| {
            config[key]
                .as_array()
                .and_then(|items| items.iter().find(|item| item["name"] == name))
        };
        if let Some(node) = find("proxies") {
            if !node["type"]
                .as_str()
                .is_some_and(|kind| !matches!(kind, "direct" | "reject" | "pass" | "dns" | "relay"))
                || node.get("interface-name").is_some()
                || node.get("routing-mark").is_some()
            {
                return Err(invalid());
            }
            if let Some(dependency) = node["dialer-proxy"]
                .as_str()
                .filter(|dependency| !dependency.is_empty())
            {
                targets.push((dependency, chain));
            }
        } else if let Some(group) = find("proxy-groups") {
            if group.get("use").is_some()
                || group["include-all"] == true
                || group["include-all-proxies"] == true
                || group["include-all-providers"] == true
            {
                return Err(invalid());
            }
            let members = group["proxies"]
                .as_array()
                .filter(|items| !items.is_empty())
                .ok_or_else(invalid)?;
            for member in members {
                targets.push((member.as_str().ok_or_else(invalid)?, chain.clone()));
            }
        } else {
            return Err(invalid());
        }
    }
    Ok(())
}

pub fn ipv6_default(config: &Value) -> bool {
    // Mihomo defaults its top-level IPv6 setting to true.
    config["ipv6"].as_bool().unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_egress_is_persisted_and_requires_explicit_resolver() {
        let legacy: NetworkOptions = serde_json::from_value(json!({"interface":"en0"})).unwrap();
        assert!(legacy.egress_interface.is_none());
        assert!(serde_json::to_value(legacy)
            .unwrap()
            .get("interface")
            .is_none());
        let mut network: NetworkOptions =
            serde_json::from_value(json!({"egressInterface":"en0","doh":true})).unwrap();
        assert_eq!(network.validate(), Err("PROXY_EGRESS_DNS_REQUIRED".into()));
        network.dns_servers = vec![
            "udp://192.168.1.2:5353".into(),
            "https://223.5.5.5/dns-query".into(),
        ];
        assert!(network.validate().is_ok());
        assert_eq!(
            serde_json::to_value(&network).unwrap()["egressInterface"],
            "en0"
        );
        network.dns_servers = vec!["system".into()];
        assert!(network.validate().is_err());
        network.egress_interface = Some("utun5".into());
        assert_eq!(
            network.validate(),
            Err("PROXY_EGRESS_INTERFACE_INVALID".into())
        );
    }

    #[test]
    fn strict_resource_group_cannot_fall_back_to_direct() {
        let mut config = json!({"mode":"rule","rules":["MATCH,account-node"],
            "proxies":[{"name":"node","type":"socks5"}],
            "proxy-groups":[{"name":"account-node","proxies":["node"]}]});
        assert!(validate_physical_route(&config).is_ok());
        config["proxy-groups"][0]["proxies"] = json!(["node", "DIRECT"]);
        assert_eq!(
            validate_physical_route(&config),
            Err("PROXY_EGRESS_UNSAFE_ROUTE".into())
        );
    }
}

fn valid_dns_server(server: &str) -> bool {
    if server
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
    {
        return false;
    }
    if server == "system" || server.parse::<IpAddr>().is_ok() {
        return true;
    }
    let url = if let Some((_, address)) = server.split_once("://") {
        if address.starts_with('/') {
            return false;
        }
        url::Url::parse(server)
    } else {
        url::Url::parse(&format!("udp://{server}"))
    };
    url.is_ok_and(|url| {
        matches!(
            url.scheme(),
            "udp" | "tcp" | "tls" | "http" | "https" | "quic"
        ) && url.host_str().is_some_and(|host| !host.is_empty())
            && url.port() != Some(0)
            && url.username().is_empty()
            && url.password().is_none()
            && (matches!(url.scheme(), "http" | "https") || url.path().is_empty())
    })
}
