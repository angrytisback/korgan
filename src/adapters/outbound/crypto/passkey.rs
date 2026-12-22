//! WebAuthn / FIDO2 Passkey adapter implementation using `webauthn-rs`.

use std::sync::Arc;
use url::Url;
use webauthn_rs::prelude::{
    AuthenticationResult, CreationChallengeResponse, DiscoverableAuthentication,
    Passkey as WebauthnPasskey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse, Webauthn, WebauthnBuilder,
};
use webauthn_rs_proto::ResidentKeyRequirement;

use crate::application::use_cases::passkeys::DEFAULT_CHALLENGE_TTL;
use crate::domain::entities::Passkey;
use crate::domain::value_objects::UserId;
use crate::ports::errors::PortError;
use crate::ports::services::WebAuthnService;

/// Outbound adapter wrapping `webauthn-rs` to conduct WebAuthn ceremonies.
#[derive(Clone)]
pub struct WebauthnRsAdapter {
    webauthn: Arc<Webauthn>,
}

impl std::fmt::Debug for WebauthnRsAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebauthnRsAdapter").finish_non_exhaustive()
    }
}

impl WebauthnRsAdapter {
    /// Constructs a new [`WebauthnRsAdapter`] from relying party configuration with a single origin.
    ///
    /// # Errors
    ///
    /// Returns a [`PortError`] if the origin cannot be parsed or Relying Party setup fails.
    pub fn new(rp_id: &str, rp_origin: &str) -> Result<Self, PortError> {
        Self::new_with_origins(rp_id, &[rp_origin])
    }

    /// Constructs a new [`WebauthnRsAdapter`] supporting one or more allowed Relying Party origins.
    ///
    /// # Errors
    ///
    /// Returns a [`PortError`] if `origins` is empty, any origin cannot be parsed,
    /// or Relying Party setup fails.
    pub fn new_with_origins(rp_id: &str, origins: &[&str]) -> Result<Self, PortError> {
        let Some((first_origin, additional_origins)) = origins.split_first() else {
            return Err(PortError::external_service(
                "webauthn",
                "at least one WebAuthn origin must be configured",
                None,
            ));
        };

        let first_url = Url::parse(first_origin).map_err(|e| {
            PortError::external_service(
                "webauthn",
                format!("failed to parse rp_origin '{first_origin}': {e}"),
                None,
            )
        })?;

        let mut builder = WebauthnBuilder::new(rp_id, &first_url).map_err(|e| {
            PortError::external_service(
                "webauthn",
                format!("failed to initialize WebauthnBuilder: {e}"),
                None,
            )
        })?;

        for extra_origin in additional_origins {
            let extra_url = Url::parse(extra_origin).map_err(|e| {
                PortError::external_service(
                    "webauthn",
                    format!("failed to parse allowed WebAuthn origin '{extra_origin}': {e}"),
                    None,
                )
            })?;
            builder = builder.append_allowed_origin(&extra_url);
        }

        let webauthn = builder
            .timeout(DEFAULT_CHALLENGE_TTL)
            .build()
            .map_err(|e| {
                PortError::external_service(
                    "webauthn",
                    format!("failed to build Webauthn instance: {e}"),
                    None,
                )
            })?;

        Ok(Self {
            webauthn: Arc::new(webauthn),
        })
    }
}

impl WebAuthnService for WebauthnRsAdapter {
    fn start_registration(
        &self,
        user_id: &UserId,
        username: &str,
        existing_passkeys: &[Passkey],
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), PortError> {
        let exclude_credentials = if existing_passkeys.is_empty() {
            None
        } else {
            let ids: Vec<_> = existing_passkeys
                .iter()
                .map(|p| p.credential_id.clone())
                .collect();
            Some(ids)
        };

        let user_uuid = user_id.as_uuid();
        let (mut options, state) = self
            .webauthn
            .start_passkey_registration(user_uuid, username, username, exclude_credentials)
            .map_err(|e| {
                PortError::external_service(
                    "webauthn",
                    format!("failed to start passkey registration: {e}"),
                    None,
                )
            })?;

        // Sign-in is usernameless and offers no credential list, so only a discoverable
        // credential can ever be used again. The library asks for the opposite by default,
        // which would let a security key enrol a passkey that locks its owner out of every
        // step-up protected operation.
        let selection = options
            .public_key
            .authenticator_selection
            .get_or_insert_default();
        selection.resident_key = Some(ResidentKeyRequirement::Required);
        selection.require_resident_key = true;

        Ok((options, state))
    }

    fn finish_registration(
        &self,
        reg_response: &RegisterPublicKeyCredential,
        reg_state: &PasskeyRegistration,
    ) -> Result<WebauthnPasskey, PortError> {
        let passkey = self
            .webauthn
            .finish_passkey_registration(reg_response, reg_state)
            .map_err(|e| {
                PortError::external_service(
                    "webauthn",
                    format!("failed to finish passkey registration: {e}"),
                    None,
                )
            })?;

        // Defence in depth, symmetrical to the login check: a passkey that was enrolled
        // without user verification could later only ever be used as a single possession
        // factor, so refuse to store it whatever the library policy says.
        if !registered_credential_is_user_verified(&passkey) {
            return Err(PortError::security(
                "passkey registration without user verification is not accepted",
            ));
        }
        Ok(passkey)
    }

    fn start_discoverable_login(
        &self,
    ) -> Result<(RequestChallengeResponse, DiscoverableAuthentication), PortError> {
        self.webauthn
            .start_discoverable_authentication()
            .map_err(|e| {
                PortError::external_service(
                    "webauthn",
                    format!("failed to start discoverable passkey authentication: {e}"),
                    None,
                )
            })
    }

    fn finish_discoverable_login(
        &self,
        auth_response: &PublicKeyCredential,
        auth_state: DiscoverableAuthentication,
        candidate_passkeys: &[Passkey],
    ) -> Result<(AuthenticationResult, WebauthnPasskey), PortError> {
        // `finish_discoverable_authentication_v2` verifies against exactly one credential, so
        // select the stored passkey the authenticator asserted with (by credential ID) up front.
        // A response for a credential outside the candidate set is rejected before any
        // cryptographic work, exactly as the library did when it matched against the full list.
        let asserted_id = auth_response.get_credential_id();
        let mut matched: Option<(&Passkey, WebauthnPasskey)> = None;
        for pk in candidate_passkeys {
            match serde_json::from_value::<WebauthnPasskey>(pk.passkey_json.clone()) {
                Ok(parsed) if parsed.cred_id().as_slice() == asserted_id => {
                    matched = Some((pk, parsed));
                    break;
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(
                        passkey_id = %pk.id,
                        user_id = %pk.user_id,
                        error = %e,
                        "skipping corrupted passkey_json during discoverable login"
                    );
                }
            }
        }
        let (stored, mut passkey) = matched.ok_or_else(|| PortError::not_found("Passkey"))?;

        let auth_result = self
            .webauthn
            .finish_discoverable_authentication_v2(auth_response, auth_state, &passkey)
            .map_err(|e| {
                PortError::external_service(
                    "webauthn",
                    format!("failed to finish discoverable passkey authentication: {e}"),
                    None,
                )
            })?;

        // Defence in depth: the ceremony is started with user verification required, but a
        // passkey session is treated as a multi-factor login (possession + biometric/PIN), so
        // never accept an assertion that does not prove it, whatever the library policy says.
        require_user_verification(auth_result.user_verified())?;

        if passkey.update_credential(&auth_result) == Some(true) {
            tracing::debug!(
                passkey_id = %stored.id,
                "updated passkey credential counter/backup state"
            );
        }

        Ok((auth_result, passkey))
    }
}

/// Whether the credential recorded at registration was created with user verification.
///
/// Read from the serialised form (the library keeps the flag in a private field). Anything
/// unexpected - a missing or non-boolean field after a library upgrade - counts as "not
/// verified", so the check fails closed and the fixture test below flags the change in CI.
fn registered_credential_is_user_verified(passkey: &WebauthnPasskey) -> bool {
    serde_json::to_value(passkey)
        .ok()
        .and_then(|v| v.get("cred")?.get("user_verified")?.as_bool())
        .unwrap_or(false)
}

/// Rejects an assertion whose authenticator did not perform user verification.
fn require_user_verification(user_verified: bool) -> Result<(), PortError> {
    if user_verified {
        Ok(())
    } else {
        Err(PortError::security(
            "passkey assertion without user verification is not accepted",
        ))
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::digest::{SHA256, digest};
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};

    use super::*;

    #[test]
    fn assertions_without_user_verification_are_rejected() {
        assert!(require_user_verification(true).is_ok());
        assert!(matches!(
            require_user_verification(false),
            Err(PortError::Cryptography(_))
        ));
    }

    #[test]
    fn invalid_origin_returns_error() {
        let adapter = WebauthnRsAdapter::new("localhost", "not a url");
        assert!(adapter.is_err());
    }

    #[test]
    fn valid_origin_constructs_adapter() {
        let adapter = WebauthnRsAdapter::new("localhost", "http://localhost:8080");
        assert!(adapter.is_ok());
    }

    #[test]
    fn start_registration_creates_challenge_and_serializes()
    -> Result<(), Box<dyn std::error::Error>> {
        let adapter = WebauthnRsAdapter::new("localhost", "http://localhost:8080")?;
        let user_id = UserId::new();
        let (chal, reg_state) = adapter.start_registration(&user_id, "testuser", &[])?;

        assert!(!chal.public_key.challenge.is_empty());

        // Sign-in offers no credential list, so the passkey has to be discoverable.
        let options = serde_json::to_value(&chal)?;
        let selection = &options["publicKey"]["authenticatorSelection"];
        assert_eq!(selection["residentKey"], "required");
        assert_eq!(selection["requireResidentKey"], true);
        // The browser gives up exactly when the server forgets the challenge.
        assert_eq!(
            options["publicKey"]["timeout"].as_u64().map(u128::from),
            Some(DEFAULT_CHALLENGE_TTL.as_millis())
        );

        // Verify serializability for Redis challenge caching
        let serialized = serde_json::to_string(&reg_state)?;
        let deserialized: PasskeyRegistration = serde_json::from_str(&serialized)?;
        assert_eq!(
            serde_json::to_string(&reg_state)?,
            serde_json::to_string(&deserialized)?
        );
        Ok(())
    }

    #[test]
    fn start_discoverable_login_creates_challenge_and_serializes()
    -> Result<(), Box<dyn std::error::Error>> {
        let adapter = WebauthnRsAdapter::new("localhost", "http://localhost:8080")?;
        let (chal, auth_state) = adapter.start_discoverable_login()?;

        assert!(!chal.public_key.challenge.is_empty());

        // Verify serializability for Redis challenge caching
        let serialized = serde_json::to_string(&auth_state)?;
        let deserialized: DiscoverableAuthentication = serde_json::from_str(&serialized)?;
        assert_eq!(
            serde_json::to_string(&auth_state)?,
            serde_json::to_string(&deserialized)?
        );
        Ok(())
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const ORIGIN: &str = "http://localhost:8080";
    const PRESENT: u8 = 0x01;
    const VERIFIED: u8 = 0x04;
    const HAS_KEY: u8 = 0x40;

    /// A security key in software: one ES256 credential, no attestation.
    struct SecurityKey {
        key: EcdsaKeyPair,
        id: Vec<u8>,
        flags: u8,
        counter: u32,
        origin: &'static str,
    }

    impl SecurityKey {
        fn new(id: &[u8]) -> Result<Self, Box<dyn std::error::Error>> {
            let algorithm = &ECDSA_P256_SHA256_ASN1_SIGNING;
            let random = SystemRandom::new();
            let key = EcdsaKeyPair::generate_pkcs8(algorithm, &random)
                .and_then(|pkcs8| {
                    EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref(), &random)
                        .map_err(|_| ring::error::Unspecified)
                })
                .map_err(|_| "key generation failed")?;
            Ok(Self {
                key,
                id: id.to_vec(),
                flags: PRESENT | VERIFIED,
                counter: 1,
                origin: ORIGIN,
            })
        }

        fn client_data(&self, kind: &str, challenge: &serde_json::Value) -> Vec<u8> {
            serde_json::json!({
                "type": kind,
                "challenge": challenge,
                "origin": self.origin,
                "crossOrigin": false,
            })
            .to_string()
            .into_bytes()
        }

        fn authenticator_data(&self, flags: u8) -> Vec<u8> {
            let mut data = digest(&SHA256, b"localhost").as_ref().to_vec();
            data.push(flags);
            data.extend(self.counter.to_be_bytes());
            data
        }

        /// Answers a registration challenge (`navigator.credentials.create`).
        fn create(
            &self,
            options: &CreationChallengeResponse,
        ) -> Result<RegisterPublicKeyCredential, Box<dyn std::error::Error>> {
            let options = serde_json::to_value(options)?;
            let point = self.key.public_key().as_ref();
            let mut data = self.authenticator_data(self.flags | HAS_KEY);
            data.extend([0; 16]); // authenticator model: not disclosed
            data.extend(u16::try_from(self.id.len())?.to_be_bytes());
            data.extend(&self.id);
            // COSE key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
            data.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 32]);
            data.extend(&point[1..33]);
            data.extend([0x22, 0x58, 32]);
            data.extend(&point[33..65]);

            // CBOR: {"fmt": "none", "attStmt": {}, "authData": data}
            let mut attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
            attestation.push(u8::try_from(data.len())?);
            attestation.extend(data);

            let client_data =
                self.client_data("webauthn.create", &options["publicKey"]["challenge"]);
            Ok(serde_json::from_value(serde_json::json!({
                "id": URL_SAFE_NO_PAD.encode(&self.id),
                "rawId": URL_SAFE_NO_PAD.encode(&self.id),
                "type": "public-key",
                "response": {
                    "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
                    "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                },
            }))?)
        }

        /// Answers a login challenge (`navigator.credentials.get`).
        fn get(
            &self,
            options: &RequestChallengeResponse,
            user: &UserId,
        ) -> Result<PublicKeyCredential, Box<dyn std::error::Error>> {
            let options = serde_json::to_value(options)?;
            let data = self.authenticator_data(self.flags);
            let client_data = self.client_data("webauthn.get", &options["publicKey"]["challenge"]);
            let mut signed = data.clone();
            signed.extend(digest(&SHA256, &client_data).as_ref());
            let signature = self
                .key
                .sign(&SystemRandom::new(), &signed)
                .map_err(|_| "signing failed")?;
            Ok(serde_json::from_value(serde_json::json!({
                "id": URL_SAFE_NO_PAD.encode(&self.id),
                "rawId": URL_SAFE_NO_PAD.encode(&self.id),
                "type": "public-key",
                "response": {
                    "authenticatorData": URL_SAFE_NO_PAD.encode(data),
                    "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                    "signature": URL_SAFE_NO_PAD.encode(signature),
                    "userHandle": URL_SAFE_NO_PAD.encode(user.as_uuid().as_bytes()),
                },
            }))?)
        }
    }

    /// Enrols `key` and returns the passkey as the database would hold it.
    fn enrol(
        adapter: &WebauthnRsAdapter,
        key: &SecurityKey,
        user: &UserId,
    ) -> Result<Passkey, Box<dyn std::error::Error>> {
        let (options, state) = adapter.start_registration(user, "ada", &[])?;
        let passkey = adapter.finish_registration(&key.create(&options)?, &state)?;
        assert_eq!(passkey.cred_id().as_slice(), key.id);
        let json = serde_json::to_value(&passkey)?;
        Ok(Passkey::new(*user, key.id.clone(), json, "key"))
    }

    fn sign_in(
        adapter: &WebauthnRsAdapter,
        key: &SecurityKey,
        stored: &[Passkey],
        user: &UserId,
    ) -> Result<
        Result<(AuthenticationResult, WebauthnPasskey), PortError>,
        Box<dyn std::error::Error>,
    > {
        let (options, state) = adapter.start_discoverable_login()?;
        Ok(adapter.finish_discoverable_login(&key.get(&options, user)?, state, stored))
    }

    #[test]
    fn a_security_key_enrols_signs_in_and_is_refused_when_cloned() -> TestResult {
        let adapter = WebauthnRsAdapter::new("localhost", ORIGIN)?;
        let user = UserId::new();
        let mut key = SecurityKey::new(b"credential-one-1")?;
        let mut stored = enrol(&adapter, &key, &user)?;
        let other = enrol(&adapter, &SecurityKey::new(b"credential-two-2")?, &user)?;
        let mut damaged = other.clone();
        damaged.passkey_json = serde_json::json!({ "cred": 1 });

        // The matching passkey is found behind a damaged and a foreign one.
        key.counter = 5;
        let candidates = [damaged, other, stored.clone()];
        let (result, updated) = sign_in(&adapter, &key, &candidates, &user)??;
        assert!(result.user_verified());
        assert_eq!(result.counter(), 5);
        assert_eq!(result.cred_id().as_slice(), key.id);
        stored.update_passkey_json(serde_json::to_value(&updated)?);
        assert_eq!(stored.passkey_json["cred"]["counter"], 5);

        // A copy of the key continues with a counter that was already seen.
        for seen in [5, 4] {
            key.counter = seen;
            let refused = sign_in(&adapter, &key, std::slice::from_ref(&stored), &user)?;
            assert!(refused.is_err(), "counter {seen} was accepted");
        }
        key.counter = 6;
        assert!(sign_in(&adapter, &key, &[stored], &user)?.is_ok());
        Ok(())
    }

    #[test]
    fn forged_passkey_logins_are_refused() -> TestResult {
        let adapter = WebauthnRsAdapter::new("localhost", ORIGIN)?;
        let user = UserId::new();
        let mut key = SecurityKey::new(b"credential-one-1")?;
        let stored = [enrol(&adapter, &key, &user)?];
        key.counter = 2;

        let mut same_id_other_key = SecurityKey::new(&key.id)?;
        same_id_other_key.counter = 2;
        assert!(sign_in(&adapter, &same_id_other_key, &stored, &user)?.is_err());

        let unknown = SecurityKey::new(b"credential-two-2")?;
        assert!(matches!(
            sign_in(&adapter, &unknown, &stored, &user)?,
            Err(PortError::NotFound { .. })
        ));

        // An answer to one challenge does not fit another one.
        let (options, _) = adapter.start_discoverable_login()?;
        let (_, other_state) = adapter.start_discoverable_login()?;
        let answer = key.get(&options, &user)?;
        assert!(
            adapter
                .finish_discoverable_login(&answer, other_state, &stored)
                .is_err()
        );

        key.flags = PRESENT;
        assert!(sign_in(&adapter, &key, &stored, &user)?.is_err());
        key.flags = PRESENT | VERIFIED;
        key.origin = "https://localhost.example";
        assert!(sign_in(&adapter, &key, &stored, &user)?.is_err());

        // Only the changed properties were wrong.
        key.origin = ORIGIN;
        assert!(sign_in(&adapter, &key, &stored, &user)?.is_ok());
        Ok(())
    }

    #[test]
    fn forged_passkey_registrations_are_refused() -> TestResult {
        let adapter = WebauthnRsAdapter::new("localhost", ORIGIN)?;
        let user = UserId::new();
        let mut key = SecurityKey::new(b"credential-one-1")?;

        key.flags = PRESENT;
        assert!(enrol(&adapter, &key, &user).is_err());
        key.flags = PRESENT | VERIFIED;
        key.origin = "https://localhost.example";
        assert!(enrol(&adapter, &key, &user).is_err());
        key.origin = ORIGIN;

        let (options, _) = adapter.start_registration(&user, "ada", &[])?;
        let (_, other_state) = adapter.start_registration(&user, "ada", &[])?;
        assert!(
            adapter
                .finish_registration(&key.create(&options)?, &other_state)
                .is_err()
        );

        // The browser is told which credentials exist, and a second one is refused.
        let stored = enrol(&adapter, &key, &user)?;
        let (options, state) = adapter.start_registration(&user, "ada", &[stored])?;
        assert_eq!(
            serde_json::to_value(&options)?["publicKey"]["excludeCredentials"][0]["id"],
            URL_SAFE_NO_PAD.encode(&key.id)
        );
        assert!(
            adapter
                .finish_registration(&key.create(&options)?, &state)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn every_configured_origin_is_accepted_and_none_is_an_error() -> TestResult {
        let second = "http://localhost:3000";
        let adapter = WebauthnRsAdapter::new_with_origins("localhost", &[ORIGIN, second])?;
        let mut key = SecurityKey::new(b"credential-one-1")?;
        key.origin = second;
        enrol(&adapter, &key, &UserId::new())?;

        assert!(WebauthnRsAdapter::new_with_origins("localhost", &[]).is_err());
        assert!(WebauthnRsAdapter::new_with_origins("localhost", &[ORIGIN, "no url"]).is_err());
        assert!(WebauthnRsAdapter::new("example.com", ORIGIN).is_err());
        Ok(())
    }

    #[test]
    fn registered_credential_user_verification_flag_is_read_and_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = |verified: bool| {
            serde_json::json!({
                "cred": {
                    "cred_id": "uZcVDBVS68E_MtAgeQpElJxldF_6cY9sSvbWqx_qRh8wiu42lyRBRmh5yFeD_r9k130dMbFHBHI9RTFgdJQIzQ",
                    "cred": {
                        "type_": "ES256",
                        "key": { "EC_EC2": {
                            "curve": "SECP256R1",
                            "x": [194,126,127,109,252,23,131,21,252,6,223,99,44,254,140,27,230,17,94,5,133,28,104,41,144,69,171,149,161,26,200,243],
                            "y": [143,123,183,156,24,178,21,248,117,159,162,69,171,52,188,252,26,59,6,47,103,92,19,58,117,103,249,0,219,8,95,196]
                        } }
                    },
                    "counter": 0,
                    "user_verified": verified,
                    "backup_eligible": false,
                    "backup_state": false,
                    "registration_policy": "required",
                    "extensions": { "cred_protect": "NotRequested", "hmac_create_secret": "NotRequested" },
                    "attestation": { "data": { "None": null }, "metadata": "None" },
                    "attestation_format": "None"
                }
            })
        };
        let verified: WebauthnPasskey = serde_json::from_value(fixture(true))?;
        let unverified: WebauthnPasskey = serde_json::from_value(fixture(false))?;
        assert!(registered_credential_is_user_verified(&verified));
        assert!(!registered_credential_is_user_verified(&unverified));
        Ok(())
    }

    #[test]
    fn passkey_and_auth_result_roundtrip_from_json() {
        let ser_auth_result = serde_json::json!({
            "cred_id": "uZcVDBVS68E_MtAgeQpElJxldF_6cY9sSvbWqx_qRh8wiu42lyRBRmh5yFeD_r9k130dMbFHBHI9RTFgdJQIzQ",
            "needs_update": false,
            "user_verified": true,
            "backup_state": false,
            "backup_eligible": false,
            "counter": 3,
            "extensions": {}
        });
        let auth_res: Result<AuthenticationResult, _> = serde_json::from_value(ser_auth_result);
        assert!(
            auth_res.is_ok(),
            "failed to parse auth_res: {:?}",
            auth_res.err()
        );

        let ser_passkey = serde_json::json!({
            "cred": {
                "cred_id": "uZcVDBVS68E_MtAgeQpElJxldF_6cY9sSvbWqx_qRh8wiu42lyRBRmh5yFeD_r9k130dMbFHBHI9RTFgdJQIzQ",
                "cred": {
                    "type_": "ES256",
                    "key": {
                        "EC_EC2": {
                            "curve": "SECP256R1",
                            "x": [194,126,127,109,252,23,131,21,252,6,223,99,44,254,140,27,230,17,94,5,133,28,104,41,144,69,171,149,161,26,200,243],
                            "y": [143,123,183,156,24,178,21,248,117,159,162,69,171,52,188,252,26,59,6,47,103,92,19,58,117,103,249,0,219,8,95,196]
                        }
                    }
                },
                "counter": 2,
                "user_verified": false,
                "backup_eligible": false,
                "backup_state": false,
                "registration_policy": "preferred",
                "extensions": {
                    "cred_protect": "NotRequested",
                    "hmac_create_secret": "NotRequested"
                },
                "attestation": {
                    "data": { "None": null },
                    "metadata": "None"
                },
                "attestation_format": "None"
            }
        });
        let passkey: Result<WebauthnPasskey, _> = serde_json::from_value(ser_passkey);
        assert!(
            passkey.is_ok(),
            "failed to parse passkey: {:?}",
            passkey.err()
        );
    }
}
