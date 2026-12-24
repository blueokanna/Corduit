//! RFC 4252 user authentication requests.
use super::packet::string;
pub(super) use crate::engine::config::ssh_options::Credential;
pub(super) use crate::engine::ssh_wire::{ED25519, public_key};
use ring::signature::KeyPair;

impl Credential {
    pub fn request(&self, username: &str, session_id: &[u8]) -> Vec<u8> {
        let mut request = vec![50];
        string(&mut request, username.as_bytes());
        string(&mut request, b"ssh-connection");
        match self {
            Self::Password(password) => {
                string(&mut request, b"password");
                request.push(0);
                string(&mut request, password);
            }
            Self::Key(key) => {
                string(&mut request, b"publickey");
                request.push(1);
                string(&mut request, ED25519);
                let mut blob = Vec::new();
                string(&mut blob, ED25519);
                string(&mut blob, key.public_key().as_ref());
                string(&mut request, &blob);
                let mut signed = Vec::new();
                string(&mut signed, session_id);
                signed.extend_from_slice(&request);
                let mut signature = Vec::new();
                string(&mut signature, ED25519);
                string(&mut signature, key.sign(&signed).as_ref());
                string(&mut request, &signature);
            }
        }
        request
    }
}
