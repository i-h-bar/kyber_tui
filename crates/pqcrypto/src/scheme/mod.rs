//! Pluggable post-quantum primitives.
//!
//! [`Kem`] and [`Dsa`] wrap the underlying implementations (`RustCrypto`'s
//! `ml-kem`, `ml-dsa` and `p384`) so that the rest of this crate can be
//! generic over the scheme in use. KEMs can be combined into a [`Hybrid`],
//! which stays secure as long as any one component is, and signature schemes
//! into a [`Composite`], which stays unforgeable as long as any one component
//! is. To change scheme, swap [`DefaultKem`] / [`DefaultDsa`] or name the
//! scheme explicitly, e.g. `KeyPair<MlKem768, MlDsa65>`.

mod composite;
mod ecdsa_p384;
mod hybrid;
mod kdf;
mod mldsa;
mod mlkem;
mod p384;

pub use self::p384::{P384, P384SecretKey};
pub use composite::{Composite, CompositeSecretKey};
pub use ecdsa_p384::EcdsaP384;

/// ML-DSA-87 combined with ECDSA P-384: a forger must break both.
pub type MlDsa87EcdsaP384 = Composite<MlDsa87, EcdsaP384>;
pub use hybrid::{Hybrid, HybridSecretKey};

/// P-384 ECDH combined with ML-KEM-1024: secure if either is.
pub type P384MlKem1024 = Hybrid<P384, MlKem1024>;
pub use mldsa::{MlDsa44, MlDsa65, MlDsa87};
pub use mlkem::{MlKem512, MlKem768, MlKem1024};

use crate::asym::CryptoError;
use zeroize::Zeroizing;

/// Size of the shared secret produced by a [`Kem`]. Fixed at 32 bytes because
/// it is used directly as an AES-256 key.
pub const SHARED_SECRET_BYTES: usize = 32;

pub type SharedSecret = [u8; SHARED_SECRET_BYTES];

/// KEM used when a type's scheme parameter is not given: the P-384 +
/// ML-KEM-1024 hybrid, so keys stay secret unless both are broken.
pub type DefaultKem = P384MlKem1024;
/// Signature scheme used when a type's scheme parameter is not given: the
/// ML-DSA-87 + ECDSA P-384 composite, so forging needs both broken.
pub type DefaultDsa = MlDsa87EcdsaP384;

/// A key-encapsulation mechanism.
pub trait Kem {
    type PublicKey: Clone;
    type SecretKey;

    const PUBLIC_KEY_BYTES: usize;
    const SECRET_KEY_BYTES: usize;
    const CIPHERTEXT_BYTES: usize;

    fn keypair() -> Result<(Self::PublicKey, Self::SecretKey), CryptoError>;

    /// The public key belonging to `sk`.
    fn public_key(sk: &Self::SecretKey) -> Self::PublicKey;

    /// Returns the shared secret and the ciphertext to send to the key's owner.
    fn encapsulate(pk: &Self::PublicKey) -> Result<(SharedSecret, Vec<u8>), CryptoError>;

    fn decapsulate(ciphertext: &[u8], sk: &Self::SecretKey) -> Result<SharedSecret, CryptoError>;

    fn public_key_to_bytes(pk: &Self::PublicKey) -> Vec<u8>;
    fn public_key_from_bytes(bytes: &[u8]) -> Result<Self::PublicKey, CryptoError>;
    fn secret_key_to_bytes(sk: &Self::SecretKey) -> Zeroizing<Vec<u8>>;
    fn secret_key_from_bytes(bytes: &[u8]) -> Result<Self::SecretKey, CryptoError>;
}

/// A digital signature algorithm producing detached signatures.
///
/// Implementations should sign with fresh randomness (hedged signing) where
/// the scheme supports it.
pub trait Dsa {
    type PublicKey: Clone;
    type SecretKey;

    const PUBLIC_KEY_BYTES: usize;
    const SECRET_KEY_BYTES: usize;
    const SIGNATURE_BYTES: usize;

    fn keypair() -> Result<(Self::PublicKey, Self::SecretKey), CryptoError>;

    /// The public key belonging to `sk`.
    fn public_key(sk: &Self::SecretKey) -> Self::PublicKey;

    /// Longest context string accepted by [`Dsa::sign`] and [`Dsa::verify`];
    /// a longer one is [`CryptoError::InvalidContext`].
    const MAX_CONTEXT_BYTES: usize;

    /// Returns a signature of exactly [`Dsa::SIGNATURE_BYTES`] bytes.
    ///
    /// `context` separates signatures made for different purposes: a signature
    /// only verifies under the context it was made with.
    fn sign(message: &[u8], context: &[u8], sk: &Self::SecretKey) -> Result<Vec<u8>, CryptoError>;

    fn verify(
        message: &[u8],
        context: &[u8],
        signature: &[u8],
        pk: &Self::PublicKey,
    ) -> Result<(), CryptoError>;

    fn public_key_to_bytes(pk: &Self::PublicKey) -> Vec<u8>;
    fn public_key_from_bytes(bytes: &[u8]) -> Result<Self::PublicKey, CryptoError>;
    fn secret_key_to_bytes(sk: &Self::SecretKey) -> Zeroizing<Vec<u8>>;
    fn secret_key_from_bytes(bytes: &[u8]) -> Result<Self::SecretKey, CryptoError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins the sizes to FIPS 203 / FIPS 204 / SEC1, guarding the type-level
    /// size arithmetic in the scheme impls.
    #[test]
    fn sizes_match_standards() {
        assert_eq!(MlKem512::PUBLIC_KEY_BYTES, 800);
        assert_eq!(MlKem512::CIPHERTEXT_BYTES, 768);
        assert_eq!(MlKem768::PUBLIC_KEY_BYTES, 1184);
        assert_eq!(MlKem768::CIPHERTEXT_BYTES, 1088);
        assert_eq!(MlKem1024::PUBLIC_KEY_BYTES, 1568);
        assert_eq!(MlKem1024::CIPHERTEXT_BYTES, 1568);
        assert_eq!(MlKem1024::SECRET_KEY_BYTES, 64);

        assert_eq!(P384::PUBLIC_KEY_BYTES, 97);
        assert_eq!(P384::CIPHERTEXT_BYTES, 97);
        assert_eq!(P384::SECRET_KEY_BYTES, 48);
        assert_eq!(P384MlKem1024::PUBLIC_KEY_BYTES, 97 + 1568);
        assert_eq!(P384MlKem1024::CIPHERTEXT_BYTES, 97 + 1568);
        assert_eq!(P384MlKem1024::SECRET_KEY_BYTES, 48 + 64);
        assert_eq!(
            DefaultKem::CIPHERTEXT_BYTES,
            P384MlKem1024::CIPHERTEXT_BYTES
        );

        assert_eq!(MlDsa44::PUBLIC_KEY_BYTES, 1312);
        assert_eq!(MlDsa44::SIGNATURE_BYTES, 2420);
        assert_eq!(MlDsa65::PUBLIC_KEY_BYTES, 1952);
        assert_eq!(MlDsa65::SIGNATURE_BYTES, 3309);
        assert_eq!(MlDsa87::PUBLIC_KEY_BYTES, 2592);
        assert_eq!(MlDsa87::SIGNATURE_BYTES, 4627);
        assert_eq!(MlDsa87::SECRET_KEY_BYTES, 32);

        assert_eq!(EcdsaP384::PUBLIC_KEY_BYTES, 97);
        assert_eq!(EcdsaP384::SECRET_KEY_BYTES, 48);
        assert_eq!(EcdsaP384::SIGNATURE_BYTES, 96);
        assert_eq!(MlDsa87EcdsaP384::PUBLIC_KEY_BYTES, 2592 + 97);
        assert_eq!(MlDsa87EcdsaP384::SECRET_KEY_BYTES, 32 + 48);
        assert_eq!(MlDsa87EcdsaP384::SIGNATURE_BYTES, 4723);
        assert_eq!(DefaultDsa::SIGNATURE_BYTES, 4723);
    }

    /// Hedged signing: the same key and message must give a different, valid
    /// signature each time.
    #[test]
    fn mlkem_public_key_from_secret() {
        let (pk, sk) = MlKem1024::keypair().unwrap();
        assert_eq!(
            MlKem1024::public_key_to_bytes(&MlKem1024::public_key(&sk)),
            MlKem1024::public_key_to_bytes(&pk)
        );
    }

    #[test]
    fn signing_is_hedged() {
        let (pk, sk) = MlDsa87::keypair().unwrap();
        let first = MlDsa87::sign(b"message", b"ctx", &sk).unwrap();
        let second = MlDsa87::sign(b"message", b"ctx", &sk).unwrap();

        assert_ne!(first, second);
        assert_eq!(first.len(), MlDsa87::SIGNATURE_BYTES);
        MlDsa87::verify(b"message", b"ctx", &first, &pk).unwrap();
        MlDsa87::verify(b"message", b"ctx", &second, &pk).unwrap();
        assert!(MlDsa87::verify(b"other message", b"ctx", &first, &pk).is_err());
    }

    /// A signature made under one context must not verify under another.
    #[test]
    fn context_separates_signatures() {
        let (pk, sk) = MlDsa87::keypair().unwrap();
        let signature = MlDsa87::sign(b"message", b"purpose-a", &sk).unwrap();

        MlDsa87::verify(b"message", b"purpose-a", &signature, &pk).unwrap();
        assert!(MlDsa87::verify(b"message", b"purpose-b", &signature, &pk).is_err());
        assert!(MlDsa87::verify(b"message", b"", &signature, &pk).is_err());
    }

    #[test]
    fn oversized_context_is_an_error() {
        let (pk, sk) = MlDsa87::keypair().unwrap();
        let context = vec![0u8; MlDsa87::MAX_CONTEXT_BYTES + 1];
        let signature = MlDsa87::sign(b"message", b"", &sk).unwrap();

        assert!(matches!(
            MlDsa87::sign(b"message", &context, &sk),
            Err(CryptoError::InvalidContext)
        ));
        assert!(matches!(
            MlDsa87::verify(b"message", &context, &signature, &pk),
            Err(CryptoError::InvalidContext)
        ));
    }
}
