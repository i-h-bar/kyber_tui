use crate::asym::CryptoError;
use crate::scheme::{DefaultDsa, DefaultKem, Dsa, Kem};
use crate::traits::{TryFromBytes, TryToBytes, deserialize_bytes, serialize_bytes};
use pqcrypto_traits::{kem::SecretKey as _, sign::SecretKey as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Secret half of a [`KeyPair`](crate::asym::KeyPair).
///
/// Keys are boxed for the same reason as [`Public`](crate::asym::public::Public).
///
/// Serialised as `kem_secret_key || signing_secret_key`.
pub struct Secret<K: Kem = DefaultKem, S: Dsa = DefaultDsa> {
    kem: Box<K::SecretKey>,
    signing: Box<S::SecretKey>,
}

impl<K: Kem, S: Dsa> Secret<K, S> {
    pub const SIZE: usize = K::SECRET_KEY_BYTES + S::SECRET_KEY_BYTES;

    #[must_use]
    pub fn new(kem: K::SecretKey, signing: S::SecretKey) -> Self {
        Self {
            kem: Box::new(kem),
            signing: Box::new(signing),
        }
    }

    #[must_use]
    pub fn kem(&self) -> &K::SecretKey {
        &self.kem
    }

    #[must_use]
    pub fn signing(&self) -> &S::SecretKey {
        &self.signing
    }
}

impl<K: Kem, S: Dsa> TryToBytes for Secret<K, S> {
    fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let mut buf = Vec::with_capacity(Self::SIZE);
        buf.extend_from_slice(self.kem.as_bytes());
        buf.extend_from_slice(self.signing.as_bytes());
        Ok(buf)
    }
}

impl<K: Kem, S: Dsa> TryFromBytes for Secret<K, S> {
    fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::SIZE {
            return Err(CryptoError::DeserialisationFailed);
        }
        let (kem, signing) = bytes.split_at(K::SECRET_KEY_BYTES);
        Ok(Self {
            kem: Box::new(
                K::SecretKey::from_bytes(kem).map_err(|_| CryptoError::DeserialisationFailed)?,
            ),
            signing: Box::new(
                S::SecretKey::from_bytes(signing)
                    .map_err(|_| CryptoError::DeserialisationFailed)?,
            ),
        })
    }
}

impl<K: Kem, S: Dsa> Serialize for Secret<K, S> {
    fn serialize<Ser: Serializer>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error> {
        serialize_bytes(self, serializer)
    }
}

impl<'de, K: Kem, S: Dsa> Deserialize<'de> for Secret<K, S> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_bytes(deserializer)
    }
}
