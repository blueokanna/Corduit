use std::net::SocketAddr;

/// Where the controller listens and what protects it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalControllerConfig {
    /// The address to bind. Port `0` asks the OS for one.
    pub addr: SocketAddr,
    /// The shared secret. Empty means "no authentication", which is only
    /// allowed on loopback.
    pub secret: String,
}

impl ExternalControllerConfig {
    /// Parse `general.external-controller` (`host:port`, `:port`, `port`)
    /// together with `general.secret`.
    ///
    /// A missing host (`:9090`) means "every interface", and a bare port is
    /// accepted as the same for convenience. Both parse to an unspecified
    /// address, which [`Self::guard`] then holds to the same secret requirement
    /// as any other non-loopback bind.
    pub fn parse(external_controller: &str, secret: Option<&str>) -> Result<Self, String> {
        let raw = external_controller.trim();
        if raw.is_empty() {
            return Err("external-controller is empty".to_string());
        }

        let candidate = if let Some(rest) = raw.strip_prefix(':') {
            format!("0.0.0.0:{rest}")
        } else if !raw.contains(':') {
            // A bare port number, e.g. `9090`.
            format!("0.0.0.0:{raw}")
        } else {
            raw.to_string()
        };

        let addr: SocketAddr = candidate
            .parse()
            .map_err(|_| format!("external-controller `{raw}` is not a host:port address"))?;

        Ok(Self {
            addr,
            secret: secret.unwrap_or_default().to_string(),
        })
    }

    /// Whether a request must present the secret.
    pub fn secret_required(&self) -> bool {
        !self.secret.is_empty()
    }

    /// Reject a configuration that would expose an unauthenticated remote
    /// control.
    ///
    /// A secret is required for any listener that is not loopback, because an
    /// open controller can select outbounds and drop connections for anyone
    /// who can reach the port.
    pub fn guard(&self) -> Result<(), String> {
        if !self.addr.ip().is_loopback() && self.secret.is_empty() {
            return Err(format!(
                "refusing to expose the external controller on {} without a secret: \
                 set `secret`, or bind to 127.0.0.1",
                self.addr
            ));
        }
        Ok(())
    }
}
