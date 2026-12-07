use crate::asym::CryptoError;
use crate::scheme::{DefaultDsa, DefaultKem, Dsa, Kem};
use crate::traits::{TryFromBytes, TryToBytes, deserialize_bytes, serialize_bytes};
use pqcrypto_traits::{kem::PublicKey as _, sign::PublicKey as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Public half of a [`KeyPair`](crate::asym::KeyPair).
///
/// Keys are boxed: ML-KEM/ML-DSA keys are kilobytes each and would otherwise
/// bloat every future and stack frame that holds one.
///
/// Serialised as `kem_public_key || signing_public_key`.
#[derive(Clone)]
pub struct Public<K: Kem = DefaultKem, S: Dsa = DefaultDsa> {
    kem: Box<K::PublicKey>,
    signing: Box<S::PublicKey>,
}

impl<K: Kem, S: Dsa> Public<K, S> {
    pub const SIZE: usize = K::PUBLIC_KEY_BYTES + S::PUBLIC_KEY_BYTES;

    #[must_use]
    pub fn new(kem: K::PublicKey, signing: S::PublicKey) -> Self {
        Self {
            kem: Box::new(kem),
            signing: Box::new(signing),
        }
    }

    #[must_use]
    pub fn kem(&self) -> &K::PublicKey {
        &self.kem
    }

    #[must_use]
    pub fn signing(&self) -> &S::PublicKey {
        &self.signing
    }
}

impl<K: Kem, S: Dsa> TryToBytes for Public<K, S> {
    fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let mut buf = Vec::with_capacity(Self::SIZE);
        buf.extend_from_slice(self.kem.as_bytes());
        buf.extend_from_slice(self.signing.as_bytes());
        Ok(buf)
    }
}

impl<K: Kem, S: Dsa> TryFromBytes for Public<K, S> {
    fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::SIZE {
            return Err(CryptoError::DeserialisationFailed);
        }
        let (kem, signing) = bytes.split_at(K::PUBLIC_KEY_BYTES);
        Ok(Self {
            kem: Box::new(
                K::PublicKey::from_bytes(kem).map_err(|_| CryptoError::DeserialisationFailed)?,
            ),
            signing: Box::new(
                S::PublicKey::from_bytes(signing)
                    .map_err(|_| CryptoError::DeserialisationFailed)?,
            ),
        })
    }
}

impl<K: Kem, S: Dsa> Serialize for Public<K, S> {
    fn serialize<Ser: Serializer>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error> {
        serialize_bytes(self, serializer)
    }
}

impl<'de, K: Kem, S: Dsa> Deserialize<'de> for Public<K, S> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_bytes(deserializer)
    }
}
