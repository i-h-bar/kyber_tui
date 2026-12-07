//! Pluggable post-quantum primitives.
//!
//! [`Kem`] and [`Dsa`] wrap the free functions exposed by the `pqcrypto-*`
//! crates so that the rest of this crate can be generic over the scheme in use.
//! To change scheme, swap [`DefaultKem`] / [`DefaultDsa`] or name the scheme
//! explicitly, e.g. `KeyPair<MlKem768, MlDsa65>`.

mod mldsa;
mod mlkem;

pub use mldsa::{MlDsa44, MlDsa65, MlDsa87};
pub use mlkem::{MlKem512, MlKem768, MlKem1024};

use crate::asym::CryptoError;
use pqcrypto_traits::{kem, sign};

/// Size of the shared secret produced by a [`Kem`]. Fixed at 32 bytes because
/// it is used directly as an AES-256 key.
pub const SHARED_SECRET_BYTES: usize = 32;

pub type SharedSecret = [u8; SHARED_SECRET_BYTES];

/// KEM used when a type's scheme parameter is not given.
pub type DefaultKem = MlKem1024;
/// Signature scheme used when a type's scheme parameter is not given.
pub type DefaultDsa = MlDsa87;

/// A key-encapsulation mechanism.
pub trait Kem {
    type PublicKey: kem::PublicKey + Clone;
    type SecretKey: kem::SecretKey + Clone;

    const PUBLIC_KEY_BYTES: usize;
    const SECRET_KEY_BYTES: usize;
    const CIPHERTEXT_BYTES: usize;

    fn keypair() -> (Self::PublicKey, Self::SecretKey);

    /// Returns the shared secret and the ciphertext to send to the key's owner.
    fn encapsulate(pk: &Self::PublicKey) -> Result<(SharedSecret, Vec<u8>), CryptoError>;

    fn decapsulate(ciphertext: &[u8], sk: &Self::SecretKey) -> Result<SharedSecret, CryptoError>;
}

/// A digital signature algorithm.
pub trait Dsa {
    type PublicKey: sign::PublicKey + Clone;
    type SecretKey: sign::SecretKey + Clone;

    const PUBLIC_KEY_BYTES: usize;
    const SECRET_KEY_BYTES: usize;

    fn keypair() -> (Self::PublicKey, Self::SecretKey);

    /// Returns `message` with its signature attached.
    fn sign(message: &[u8], sk: &Self::SecretKey) -> Vec<u8>;

    /// Verifies a message produced by [`Dsa::sign`] and returns the original message.
    fn open(signed_message: &[u8], pk: &Self::PublicKey) -> Result<Vec<u8>, CryptoError>;
}
