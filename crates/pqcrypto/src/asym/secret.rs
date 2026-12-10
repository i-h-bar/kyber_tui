use crate::asym::CryptoError;
use crate::scheme::{DefaultDsa, DefaultKem, Dsa, Kem};
use crate::traits::{TryFromBytes, deserialize_secret_bytes};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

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

impl<K: Kem, S: Dsa> Secret<K, S> {
    /// Serialise as `kem_secret_key || signing_secret_key`.
    ///
    /// Not [`TryToBytes`](crate::traits::TryToBytes): the bytes are wiped on
    /// drop. The buffer has exact capacity, so building it never reallocates
    /// and leaves an unwiped copy behind.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut buf = Zeroizing::new(Vec::with_capacity(Self::SIZE));
        buf.extend_from_slice(&K::secret_key_to_bytes(&self.kem));
        buf.extend_from_slice(&S::secret_key_to_bytes(&self.signing));
        buf
    }
}

impl<K: Kem, S: Dsa> TryFromBytes for Secret<K, S> {
    fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::SIZE {
            return Err(CryptoError::DeserialisationFailed);
        }
        let (kem, signing) = bytes.split_at(K::SECRET_KEY_BYTES);
        Ok(Self {
            kem: Box::new(K::secret_key_from_bytes(kem)?),
            signing: Box::new(S::secret_key_from_bytes(signing)?),
        })
    }
}

impl<K: Kem, S: Dsa> Serialize for Secret<K, S> {
    fn serialize<Ser: Serializer>(&self, serializer: Ser) -> Result<Ser::Ok, Ser::Error> {
        serializer.serialize_bytes(&self.to_bytes())
    }
}

impl<'de, K: Kem, S: Dsa> Deserialize<'de> for Secret<K, S> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_secret_bytes(deserializer)
    }
}
