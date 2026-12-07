use crate::asym::CryptoError;
use crate::scheme::{DefaultKem, Kem};
use crate::traits::{TryFromBytes, TryToBytes, deserialize_bytes, serialize_bytes};
use serde::{Deserializer, Serializer};
use std::marker::PhantomData;

pub mod asym;
pub mod scheme;
pub mod sym;
pub mod traits;

pub const NONCE_BYTES: usize = 12;

/// A message encrypted with a [`Kem`]-derived AES-256-GCM key and signed by the sender.
///
/// Serialised as `kem_ciphertext || nonce || signed_ciphertext`, where the
/// length of `kem_ciphertext` is fixed by `K`.
pub struct EncryptedMessage<K: Kem = DefaultKem> {
    pub kem_ciphertext: Vec<u8>,
    pub nonce: [u8; NONCE_BYTES],
    pub signed_ciphertext: Vec<u8>,
    _kem: PhantomData<K>,
}

impl<K: Kem> EncryptedMessage<K> {
    const HEADER_BYTES: usize = K::CIPHERTEXT_BYTES + NONCE_BYTES;

    /// Fails if `kem_ciphertext` is not the length `K` produces.
    pub fn new(
        kem_ciphertext: Vec<u8>,
        nonce: [u8; NONCE_BYTES],
        signed_ciphertext: Vec<u8>,
    ) -> Result<Self, CryptoError> {
        if kem_ciphertext.len() != K::CIPHERTEXT_BYTES {
            return Err(CryptoError::EncapsulationFailed);
        }
        Ok(Self {
            kem_ciphertext,
            nonce,
            signed_ciphertext,
            _kem: PhantomData,
        })
    }
}

// Manual impl: a derive would needlessly require `K: Clone`.
impl<K: Kem> Clone for EncryptedMessage<K> {
    fn clone(&self) -> Self {
        Self {
            kem_ciphertext: self.kem_ciphertext.clone(),
            nonce: self.nonce,
            signed_ciphertext: self.signed_ciphertext.clone(),
            _kem: PhantomData,
        }
    }
}

impl<K: Kem> TryToBytes for EncryptedMessage<K> {
    fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        if self.kem_ciphertext.len() != K::CIPHERTEXT_BYTES {
            return Err(CryptoError::SerializationFailed);
        }
        let mut buf = Vec::with_capacity(Self::HEADER_BYTES + self.signed_ciphertext.len());
        buf.extend_from_slice(&self.kem_ciphertext);
        buf.extend_from_slice(&self.nonce);
        buf.extend_from_slice(&self.signed_ciphertext);
        Ok(buf)
    }
}

impl<K: Kem> TryFromBytes for EncryptedMessage<K> {
    fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < Self::HEADER_BYTES {
            return Err(CryptoError::DeserialisationFailed);
        }
        let (kem_ciphertext, rest) = bytes.split_at(K::CIPHERTEXT_BYTES);
        let (nonce, signed_ciphertext) = rest.split_at(NONCE_BYTES);
        Ok(Self {
            kem_ciphertext: kem_ciphertext.to_vec(),
            nonce: nonce
                .try_into()
                .map_err(|_| CryptoError::DeserialisationFailed)?,
            signed_ciphertext: signed_ciphertext.to_vec(),
            _kem: PhantomData,
        })
    }
}

impl<K: Kem> serde::Serialize for EncryptedMessage<K> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_bytes(self, serializer)
    }
}

impl<'de, K: Kem> serde::Deserialize<'de> for EncryptedMessage<K> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_bytes(deserializer)
    }
}
