//! Proxy listener endpoint configuration model from proxy.ProxyListener.

use serde::{Deserialize, Serialize};

pub const DEFAULT_PORT: u16 = 8080;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Bind {
    #[default]
    Loopback,
    All,
    Specific,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cert {
    SelfSigned,
    #[default]
    PerHost,
    SpecificHostname,
    Custom,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceTls {
    #[default]
    Off,
    Localhost,
    Address,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProxyListener {
    pub running: bool,
    pub port: u16,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub explicit_port: bool,
    pub bind: Bind,
    pub bind_address: String,
    pub invisible: bool,
    pub redirect_host: String,
    pub redirect_port: u16,
    pub service_tls: ServiceTls,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_ca: Option<super::local_listener::ServiceCa>,
    pub force_tls: bool,
    pub cert: Cert,
    pub cert_hostname: String,
    #[serde(skip)]
    pub cert_file: String,
    #[serde(skip)]
    pub cert_password: String,
    #[serde(skip)]
    pub custom: Option<super::local_listener::CustomCertificate>,
    pub tls_protocols: String,
    pub http2: bool,
}

impl Default for ProxyListener {
    fn default() -> Self {
        Self {
            running: true,
            port: DEFAULT_PORT,
            explicit_port: false,
            bind: Bind::Loopback,
            bind_address: String::new(),
            invisible: false,
            redirect_host: String::new(),
            redirect_port: 0,
            service_tls: ServiceTls::Off,
            service_ca: None,
            force_tls: false,
            cert: Cert::PerHost,
            cert_hostname: String::new(),
            cert_file: String::new(),
            cert_password: String::new(),
            custom: None,
            tls_protocols: String::new(),
            http2: true,
        }
    }
}

fn format_endpoint(host: &str, port: u16) -> String {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => std::net::SocketAddr::new(ip, port).to_string(),
        Err(_) => format!("{host}:{port}"),
    }
}

impl ProxyListener {
    pub fn with_port(port: u16) -> Self {
        Self {
            port,
            explicit_port: true,
            ..Self::default()
        }
    }

    pub fn loopback_only(&self) -> bool {
        self.bind == Bind::Loopback
    }

    pub fn bind_host(&self) -> &str {
        match self.bind {
            Bind::Loopback => "127.0.0.1",
            Bind::All => "0.0.0.0",
            Bind::Specific => {
                if self.bind_address.trim().is_empty() {
                    "0.0.0.0"
                } else {
                    self.bind_address.trim()
                }
            }
        }
    }

    pub fn interface_label(&self) -> String {
        format_endpoint(self.bind_host(), self.port)
    }

    pub fn redirect_label(&self) -> String {
        let host = self.redirect_host.trim();
        if host.is_empty() {
            return String::new();
        }
        if self.redirect_port > 0 {
            format_endpoint(host, self.redirect_port)
        } else {
            host.to_string()
        }
    }

    pub fn cert_label(&self) -> &str {
        match self.cert {
            Cert::SelfSigned => "Self-signed",
            Cert::PerHost => "Per-host",
            Cert::SpecificHostname => {
                if self.cert_hostname.trim().is_empty() {
                    "Specific hostname"
                } else {
                    self.cert_hostname.trim()
                }
            }
            Cert::Custom => "Custom",
        }
    }

    pub fn tls_label(&self) -> &str {
        if self.tls_protocols.trim().is_empty() {
            "Default"
        } else {
            self.tls_protocols.trim()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_explicit_port_are_distinguished() {
        let default = ProxyListener::default();
        assert_eq!(default.port, DEFAULT_PORT);
        assert!(default.running);
        assert!(!default.explicit_port);

        let explicit = ProxyListener::with_port(DEFAULT_PORT);
        assert_eq!(explicit.port, DEFAULT_PORT);
        assert!(explicit.explicit_port);

        let encoded = serde_json::to_string(&default).unwrap();
        assert!(!encoded.contains("explicitPort"));
        let decoded: ProxyListener = serde_json::from_str(&encoded).unwrap();
        assert!(!decoded.explicit_port);

        let encoded_explicit = serde_json::to_string(&explicit).unwrap();
        assert!(encoded_explicit.contains("explicitPort"));
        let decoded_explicit: ProxyListener = serde_json::from_str(&encoded_explicit).unwrap();
        assert!(decoded_explicit.explicit_port);
    }

    #[test]
    fn interface_labels_match_bind_modes_and_clone_edits_stay_isolated() {
        let mut l = ProxyListener::with_port(8081);
        assert_eq!(l.interface_label(), "127.0.0.1:8081");

        l.bind = Bind::All;
        assert_eq!(l.interface_label(), "0.0.0.0:8081");

        l.bind = Bind::Specific;
        l.bind_address = "192.168.21.227".to_string();
        assert_eq!(l.interface_label(), "192.168.21.227:8081");

        l.bind_address.clear();
        assert_eq!(l.interface_label(), "0.0.0.0:8081");

        let orig = ProxyListener::default();
        let mut copy = orig.clone();
        copy.port = 9999;
        copy.bind = Bind::All;
        assert_eq!(orig.port, 8080);
        assert_eq!(orig.bind, Bind::Loopback);
    }
}
