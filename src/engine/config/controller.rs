use std::net::SocketAddr;

/// Where the controller listens and what protects it.
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalControllerConfig {
    /// The address to bind. Port `0` asks the OS for one.
    pub addr: SocketAddr,
    /// Shared secret required for every controller address.
    pub secret: String,
}

impl std::fmt::Debug for ExternalControllerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalControllerConfig")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl ExternalControllerConfig {
    /// Parse `general.external-controller` (`host:port`, `:port`, `port`)
    /// together with `general.secret`.
    ///
    /// A missing host (`:9090`) means "every interface", and a bare port is
    /// accepted as the same for convenience.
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

    pub(crate) fn from_general(general: &super::GeneralConfig) -> Result<Option<Self>, String> {
        general
            .external_controller
            .as_deref()
            .map(|address| {
                let config = Self::parse(address, general.secret.as_deref())?;
                config.guard()?;
                Ok(config)
            })
            .transpose()
    }

    /// Validate that the secret can be sent as an HTTP credential.
    pub fn guard(&self) -> Result<(), String> {
        if self.secret.trim().is_empty() {
            return Err("external-controller requires a non-empty secret on every address".into());
        }
        if self
            .secret
            .bytes()
            .any(|byte| !(0x21..=0x7e).contains(&byte))
        {
            return Err(
                "external-controller secret must contain visible ASCII without whitespace".into(),
            );
        }
        Ok(())
    }
}
