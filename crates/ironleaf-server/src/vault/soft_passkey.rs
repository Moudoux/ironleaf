//! A software passkey with the PRF extension, for tests only: it answers the
//! server's registration and unlock options the way a browser would, with a
//! P-256 key and no attestation, so the whole ceremony runs without one.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};

use super::{b64, unb64};

const ORIGIN: &str = crate::tests::PUBLIC_URL;
const RP_ID: &str = "ironleaf.test";
const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const HAS_CREDENTIAL: u8 = 0x40;

pub(super) struct SoftPasskey {
    key: EcdsaKeyPair,
    pub(super) cred_id: Vec<u8>,
    /// What the PRF is keyed with; a real one never leaves the passkey.
    prf_key: [u8; 32],
    /// Clear it to act like a key that only checked presence.
    pub(super) verifies_user: bool,
}

impl SoftPasskey {
    pub(super) fn new(cred_id: &[u8]) -> Self {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let mut prf_key = [0x5a; 32];
        prf_key[..cred_id.len().min(32)].copy_from_slice(&cred_id[..cred_id.len().min(32)]);
        Self {
            key,
            cred_id: cred_id.to_vec(),
            prf_key,
            verifies_user: true,
        }
    }

    /// The PRF output for `salt`: 32 bytes, always the same for one salt.
    pub(super) fn prf(&self, salt: &[u8]) -> [u8; 32] {
        let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &self.prf_key);
        aws_lc_rs::hmac::sign(&key, salt)
            .as_ref()
            .try_into()
            .unwrap()
    }

    fn auth_data(&self, extra_flags: u8) -> Vec<u8> {
        let mut flags = USER_PRESENT | extra_flags;
        if self.verifies_user {
            flags |= USER_VERIFIED;
        }
        let mut d = sha256(RP_ID.as_bytes()).to_vec();
        d.push(flags);
        d.extend([0; 4]);
        d
    }

    fn client_data(kind: &str, options: &Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": kind,
            "challenge": options["publicKey"]["challenge"],
            "origin": ORIGIN,
            "crossOrigin": false,
        }))
        .unwrap()
    }

    /// What the browser sends to `/passkeys/register/finish`.
    pub(super) fn create(&self, options: &Value) -> Value {
        let mut data = self.auth_data(HAS_CREDENTIAL);
        data.extend([0; 16]);
        data.extend((self.cred_id.len() as u16).to_be_bytes());
        data.extend(&self.cred_id);
        // COSE: EC2, ES256, P-256, then the uncompressed point's halves.
        let point = self.key.public_key().as_ref();
        data.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        data.extend(&point[1..33]);
        data.extend([0x22, 0x58, 0x20]);
        data.extend(&point[33..65]);
        // CBOR: {"fmt": "none", "attStmt": {}, "authData": data}.
        let mut att = vec![0xa3, 0x63];
        att.extend(b"fmt");
        att.push(0x64);
        att.extend(b"none");
        att.push(0x67);
        att.extend(b"attStmt");
        att.extend([0xa0, 0x68]);
        att.extend(b"authData");
        att.push(0x59);
        att.extend((data.len() as u16).to_be_bytes());
        att.extend(&data);
        json!({
            "id": b64(&self.cred_id),
            "rawId": b64(&self.cred_id),
            "type": "public-key",
            "extensions": {},
            "response": {
                "attestationObject": b64(&att),
                "clientDataJSON": b64(&Self::client_data("webauthn.create", options)),
            },
        })
    }

    /// What the browser sends to `/passkey/finish`: the assertion, and the
    /// PRF output for the salt the options name for this passkey.
    pub(super) fn get(&self, options: &Value) -> (Value, String) {
        let client = Self::client_data("webauthn.get", options);
        let data = self.auth_data(0);
        let mut signed = data.clone();
        signed.extend(sha256(&client));
        let sig = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        let prf = &options["publicKey"]["extensions"]["prf"];
        let salt = prf["evalByCredential"][b64(&self.cred_id)]["first"]
            .as_str()
            .or(prf["eval"]["first"].as_str())
            .map(|s| unb64(s).unwrap())
            .unwrap_or_default();
        let credential = json!({
            "id": b64(&self.cred_id),
            "rawId": b64(&self.cred_id),
            "type": "public-key",
            "extensions": {},
            "response": {
                "authenticatorData": b64(&data),
                "clientDataJSON": b64(&client),
                "signature": b64(sig.as_ref()),
                "userHandle": null,
            },
        });
        (credential, b64(&self.prf(&salt)))
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data)
        .as_ref()
        .try_into()
        .unwrap()
}
