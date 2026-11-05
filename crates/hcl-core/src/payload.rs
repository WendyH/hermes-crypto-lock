//! Decrypted payload structures. None of these types renders its contents in
//! `Debug`, and every structure that holds secret material zeroizes it on drop.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::ids::{ClientId, SessionId};

/// One declarative proxy route handed to the agent: base URL plus a revocable
/// `lease_token`. The real upstream secret never appears here.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyLease {
    pub base_url: String,
    /// `hcl_lease_...`, bound to the tenant, the route list and the host IP.
    pub lease_token: String,
}

impl std::fmt::Debug for ProxyLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyLease")
            .field("base_url", &self.base_url)
            .field("lease_token", &"<redacted>")
            .finish()
    }
}

impl Drop for ProxyLease {
    fn drop(&mut self) {
        self.lease_token.zeroize();
    }
}

/// Plaintext JSON encrypted into the session envelope.
#[derive(Serialize, Deserialize)]
pub struct SessionPayload {
    pub client_id: ClientId,
    #[serde(with = "crate::timestamp::rfc3339_secs")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "crate::timestamp::rfc3339_secs_opt")]
    pub lease_expires_at: Option<DateTime<Utc>>,
    pub proxies: BTreeMap<String, ProxyLease>,
    pub schema_version: u16,
    pub secrets: BTreeMap<String, String>,
    pub session_id: SessionId,
}

impl SessionPayload {
    pub const SCHEMA_VERSION: u16 = 1;
}

impl Drop for SessionPayload {
    fn drop(&mut self) {
        for value in self.secrets.values_mut() {
            value.zeroize();
        }
    }
}

/// The only object `vault-client` ever writes to stdout.
#[derive(Serialize)]
pub struct ClientOutput {
    #[serde(with = "crate::timestamp::rfc3339_secs_opt")]
    pub lease_expires_at: Option<DateTime<Utc>>,
    pub proxies: BTreeMap<String, ProxyLease>,
    pub secrets: BTreeMap<String, String>,
}

impl Drop for ClientOutput {
    fn drop(&mut self) {
        for value in self.secrets.values_mut() {
            value.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_output_is_compact_and_sorted() {
        let output = ClientOutput {
            lease_expires_at: None,
            proxies: BTreeMap::new(),
            secrets: [
                ("B".to_string(), "2".to_string()),
                ("A".to_string(), "1".to_string()),
            ]
            .into_iter()
            .collect(),
        };
        let json = serde_json::to_string(&output).unwrap();
        assert_eq!(
            json,
            r#"{"lease_expires_at":null,"proxies":{},"secrets":{"A":"1","B":"2"}}"#
        );
    }
}
