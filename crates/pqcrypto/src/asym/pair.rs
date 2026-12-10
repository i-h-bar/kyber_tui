use crate::asym::public::Public;
use crate::asym::secret::Secret;
use crate::scheme::{DefaultDsa, DefaultKem, Dsa, Kem, SharedSecret};
use crate::traits::{TryFromBytes, TryToBytes, deserialize_secret_bytes};
use crate::{EncryptedMessage, NONCE_BYTES};
use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::{Aead, OsRng};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser};
use thiserror::Error;
use zeroize::Zeroizing;

/// Signature context string (FIPS 204 style) for signatures over an [`EncryptedMessage`].
///
/// Domain-separates these signatures from any other signature made with the
/// same key. Bump the version if the signed layout changes.
pub const MESSAGE_SIGNATURE_CONTEXT: &[u8] = b"kyber_tui/encrypted-message/v1";

#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("keypair generation failed")]
    GenerationFailed,
    #[error("encapsulation failed")]
    EncapsulationFailed,
    #[error("decapsulation failed")]
    DecapsulationFailed,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("signing failed")]
    SigningFailed,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("context string longer than the scheme allows")]
    InvalidContext,
    #[error("deserialization failed")]
    DeserialisationFailed,
    #[error("serialization failed")]
    SerializationFailed,
}

/// A KEM keypair plus a signing keypair.
///
/// Serialised as `public || secret`.
pub struct KeyPair<K: Kem = DefaultKem, S: Dsa = DefaultDsa> {
    pub public: Public<K, S>,
    secret: Secret<K, S>,
}

impl<K: Kem, S: Dsa> KeyPair<K, S> {
    pub const SIZE: usize = Public::<K, S>::SIZE + Secret::<K, S>::SIZE;

    /// Generate a fresh KEM + signing keypair.
    pub fn generate() -> Result<Self, CryptoError> {
        let (kem_public, kem_secret) = K::keypair()?;
        let (sign_public, sign_secret) = S::keypair()?;

        Ok(Self {
            public: Public::new(kem_public, sign_public),
            secret: Secret::new(kem_secret, sign_secret),
        })
    }

    /// Encrypt `plaintext` for `recipient`, signing it with this keypair. Returning the encrypted message & shared secret
    pub fn encrypt_with_secret<T: TryToBytes>(
        &self,
        plaintext: &T,
        recipient: &Public<K, S>,
    ) -> Result<(EncryptedMessage<K>, SharedSecret), CryptoError> {
        self.encrypt_raw(plaintext.to_bytes()?.as_slice(), recipient)
    }

    /// Encrypt `plaintext` for `recipient`, signing it with this keypair.
    pub fn encrypt_raw(
        &self,
        plaintext: &[u8],
        recipient: &Public<K, S>,
    ) -> Result<(EncryptedMessage<K>, SharedSecret), CryptoError> {
        let (shared_secret, kem_ciphertext) = K::encapsulate(recipient.kem())?;

        let mut nonce = [0u8; NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce);
        let aes_ciphertext = Aes256Gcm::new_from_slice(&shared_secret)
            .map_err(|_| CryptoError::EncryptionFailed)?
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let signature = S::sign(
            &signed_transcript(&kem_ciphertext, &nonce, &aes_ciphertext),
            MESSAGE_SIGNATURE_CONTEXT,
            self.secret.signing(),
        )?;
        // `signature || aes_ciphertext`; split again in `verify_and_decrypt`.
        let mut signed_ciphertext = signature;
        signed_ciphertext.extend_from_slice(&aes_ciphertext);

        Ok((
            EncryptedMessage::new(kem_ciphertext, nonce, signed_ciphertext)?,
            shared_secret,
        ))
    }

    pub fn encrypt<T: TryToBytes>(
        &self,
        obj: &T,
        recipient: &Public<K, S>,
    ) -> Result<EncryptedMessage<K>, CryptoError> {
        self.encrypt_raw(obj.to_bytes()?.as_slice(), recipient)
            .map(|(encrypted_message, _)| encrypted_message)
    }

    /// Decrypt an `EncryptedMessage`, verifying it was signed by `sender`.
    pub fn decrypt_raw(
        &self,
        msg: &EncryptedMessage<K>,
        sender: &Public<K, S>,
    ) -> Result<Vec<u8>, CryptoError> {
        let shared_secret = K::decapsulate(&msg.kem_ciphertext, self.secret.kem())?;
        Self::verify_and_decrypt(msg, &shared_secret, sender)
    }

    pub fn decrypt<T: TryFromBytes>(
        &self,
        msg: &EncryptedMessage<K>,
        sender: &Public<K, S>,
    ) -> Result<T, CryptoError> {
        let bytes = self.decrypt_raw(msg, sender)?;

        T::from_bytes(&bytes).map_err(|_| CryptoError::DeserialisationFailed)
    }

    pub fn decrypt_with_secret<T: TryFromBytes>(
        &self,
        msg: &EncryptedMessage<K>,
        secret: &SharedSecret,
        sender: &Public<K, S>,
    ) -> Result<T, CryptoError> {
        let bytes = Self::verify_and_decrypt(msg, secret, sender)?;

        T::from_bytes(&bytes).map_err(|_| CryptoError::DeserialisationFailed)
    }

    /// Check `msg` was signed by `sender`, then AES-decrypt it with `shared_secret`.
    fn verify_and_decrypt(
        msg: &EncryptedMessage<K>,
        shared_secret: &SharedSecret,
        sender: &Public<K, S>,
    ) -> Result<Vec<u8>, CryptoError> {
        let (signature, aes_ciphertext) = msg
            .signed_ciphertext
            .split_at_checked(S::SIGNATURE_BYTES)
            .ok_or(CryptoError::VerificationFailed)?;
        S::verify(
            &signed_transcript(&msg.kem_ciphertext, &msg.nonce, aes_ciphertext),
            MESSAGE_SIGNATURE_CONTEXT,
            signature,
            sender.signing(),
        )?;

        Aes256Gcm::new_from_slice(shared_secret)
            .map_err(|_| CryptoError::DecryptionFailed)?
            .decrypt(Nonce::from_slice(&msg.nonce), aes_ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)
    }
}

/// The bytes a message's signature covers: `kem_ciphertext || nonce || aes_ciphertext`.
///
/// Covering every field means none can be swapped without invalidating the
/// signature. `kem_ciphertext` and `nonce` have fixed lengths for a given scheme,
/// so the concatenation is unambiguous.
fn signed_transcript(kem_ciphertext: &[u8], nonce: &[u8], aes_ciphertext: &[u8]) -> Vec<u8> {
    [kem_ciphertext, nonce, aes_ciphertext].concat()
}

impl<K: Kem, S: Dsa> KeyPair<K, S> {
    /// Serialise as `public || secret`.
    ///
    /// Not [`TryToBytes`]: the bytes hold the secret keys, so they are wiped
    /// on drop. The buffer has exact capacity, so building it never
    /// reallocates and leaves an unwiped copy behind.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let mut buf = Zeroizing::new(Vec::with_capacity(Self::SIZE));
        buf.extend_from_slice(&self.public.to_bytes()?);
        buf.extend_from_slice(&self.secret.to_bytes());
        Ok(buf)
    }
}

impl<K: Kem, S: Dsa> TryFromBytes for KeyPair<K, S> {
    fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::SIZE {
            return Err(CryptoError::DeserialisationFailed);
        }
        let (public, secret) = bytes
            .split_at_checked(Public::<K, S>::SIZE)
            .ok_or(CryptoError::DeserialisationFailed)?;
        let secret = Secret::<K, S>::from_bytes(secret)?;
        // The stored public half must belong to the secret half, or this pair
        // would advertise keys its signatures and ciphertexts don't match.
        let derived = Public::new(K::public_key(secret.kem()), S::public_key(secret.signing()));
        if derived.to_bytes()? != public {
            return Err(CryptoError::DeserialisationFailed);
        }
        Ok(Self {
            public: derived,
            secret,
        })
    }
}

impl<K: Kem, S: Dsa> Serialize for KeyPair<K, S> {
    fn serialize<Ser: Serializer>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error> {
        serializer.serialize_bytes(&self.to_bytes().map_err(ser::Error::custom)?)
    }
}

impl<'de, K: Kem, S: Dsa> Deserialize<'de> for KeyPair<K, S> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_secret_bytes(deserializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheme::{MlDsa44, MlDsa65, MlKem512, MlKem768};

    fn round_trip<K: Kem, S: Dsa>() {
        let alice = KeyPair::<K, S>::generate().unwrap();
        let bob = KeyPair::<K, S>::generate().unwrap();
        let plaintext = b"correct horse battery staple";

        let (msg, secret) = alice.encrypt_raw(plaintext, &bob.public).unwrap();
        assert_eq!(msg.kem_ciphertext.len(), K::CIPHERTEXT_BYTES);

        // Over the wire and back.
        let msg = EncryptedMessage::<K>::from_bytes(&msg.to_bytes().unwrap()).unwrap();
        assert_eq!(bob.decrypt_raw(&msg, &alice.public).unwrap(), plaintext);

        // Same message, decrypted with the shared secret instead of the KEM.
        let decrypted: Vec<u8> = bob
            .decrypt_with_secret(&msg, &secret, &alice.public)
            .unwrap();
        assert_eq!(decrypted, plaintext);

        // Signature from the wrong sender is rejected.
        let mallory = KeyPair::<K, S>::generate().unwrap();
        assert!(matches!(
            bob.decrypt_raw(&msg, &mallory.public),
            Err(CryptoError::VerificationFailed)
        ));
    }

    impl TryFromBytes for Vec<u8> {
        fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
            Ok(bytes.to_vec())
        }
    }

    #[test]
    fn default_schemes_round_trip() {
        round_trip::<DefaultKem, DefaultDsa>();
    }

    #[test]
    fn other_schemes_round_trip() {
        round_trip::<MlKem512, MlDsa44>();
        round_trip::<MlKem768, MlDsa65>();
    }

    #[test]
    fn keypair_serde_round_trip() {
        let pair = KeyPair::<DefaultKem, DefaultDsa>::generate().unwrap();
        let restored =
            KeyPair::<DefaultKem, DefaultDsa>::from_bytes(&pair.to_bytes().unwrap()).unwrap();
        assert_eq!(restored.to_bytes().unwrap(), pair.to_bytes().unwrap());
    }

    #[test]
    fn tampered_message_is_rejected() {
        let alice = KeyPair::<DefaultKem, DefaultDsa>::generate().unwrap();
        let bob = KeyPair::<DefaultKem, DefaultDsa>::generate().unwrap();
        let (msg, _) = alice.encrypt_raw(b"secret", &bob.public).unwrap();

        // Flip a bit in the signature, then in the AES ciphertext after it.
        for index in [0, DefaultDsa::SIGNATURE_BYTES] {
            let mut tampered = msg.clone();
            tampered.signed_ciphertext[index] ^= 1;
            assert!(matches!(
                bob.decrypt_raw(&tampered, &alice.public),
                Err(CryptoError::VerificationFailed)
            ));
        }

        // Swapping in another KEM ciphertext or nonce breaks the signature,
        // before decapsulation or AES-GCM ever see it.
        let mut other_kem = msg.clone();
        other_kem.kem_ciphertext[0] ^= 1;
        let mut other_nonce = msg.clone();
        other_nonce.nonce[0] ^= 1;
        for tampered in [other_kem, other_nonce] {
            let secret = bob.secret.kem();
            let shared = DefaultKem::decapsulate(&msg.kem_ciphertext, secret).unwrap();
            assert!(matches!(
                KeyPair::<DefaultKem, DefaultDsa>::verify_and_decrypt(
                    &tampered,
                    &shared,
                    &alice.public
                ),
                Err(CryptoError::VerificationFailed)
            ));
        }

        // A signature with no ciphertext behind it is rejected, not a panic.
        let mut truncated = msg;
        truncated
            .signed_ciphertext
            .truncate(DefaultDsa::SIGNATURE_BYTES - 1);
        assert!(bob.decrypt_raw(&truncated, &alice.public).is_err());
    }

    /// Serialised secrets are wiped on drop, and sized exactly so building
    /// them never reallocates and leaves an unwiped copy behind.
    #[test]
    fn serialised_secrets_are_zeroizing() {
        type P = KeyPair<DefaultKem, DefaultDsa>;
        let pair = P::generate().unwrap();
        let bytes: Zeroizing<Vec<u8>> = pair.to_bytes().unwrap();
        assert_eq!(bytes.capacity(), P::SIZE);
        let secret: Zeroizing<Vec<u8>> = pair.secret.to_bytes();
        assert_eq!(secret.capacity(), Secret::<DefaultKem, DefaultDsa>::SIZE);
    }

    /// A stored public half that doesn't belong to the secret half is
    /// rejected on load, rather than producing signatures nobody can verify.
    #[test]
    fn mismatched_public_and_secret_halves_rejected() {
        type P = KeyPair<DefaultKem, DefaultDsa>;
        let a = P::generate().unwrap().to_bytes().unwrap();
        let b = P::generate().unwrap().to_bytes().unwrap();
        let public = Public::<DefaultKem, DefaultDsa>::SIZE;
        let kem = DefaultKem::PUBLIC_KEY_BYTES;

        let whole_public = [&b[..public], &a[public..]].concat();
        let kem_public = [&b[..kem], &a[kem..]].concat();
        let signing_public = [&a[..kem], &b[kem..public], &a[public..]].concat();
        for bytes in [whole_public, kem_public, signing_public] {
            assert!(matches!(
                P::from_bytes(&bytes),
                Err(CryptoError::DeserialisationFailed)
            ));
        }
        P::from_bytes(&a).unwrap();
    }

    #[test]
    fn truncated_message_is_rejected() {
        let bytes = vec![0u8; MlKem768::CIPHERTEXT_BYTES + NONCE_BYTES - 1];
        assert!(EncryptedMessage::<MlKem768>::from_bytes(&bytes).is_err());
    }
}
