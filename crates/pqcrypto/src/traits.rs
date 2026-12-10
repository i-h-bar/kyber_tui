use crate::asym::CryptoError;
use serde::{Deserializer, Serializer, de, ser};
use zeroize::Zeroizing;

pub trait TryToBytes {
    fn to_bytes(&self) -> Result<Vec<u8>, CryptoError>;
}

pub trait TryFromBytes: Sized {
    fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError>;
}

/// Serde `serialize` for any [`TryToBytes`] type.
pub(crate) fn serialize_bytes<T: TryToBytes, S: Serializer>(
    value: &T,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(&value.to_bytes().map_err(ser::Error::custom)?)
}

/// Serde `deserialize` for any [`TryFromBytes`] type.
pub(crate) fn deserialize_bytes<'de, T: TryFromBytes, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    let bytes = <Vec<u8> as serde::Deserialize>::deserialize(deserializer)?;
    T::from_bytes(&bytes).map_err(de::Error::custom)
}

/// Serde `deserialize` for a [`TryFromBytes`] type holding secrets: the
/// intermediate buffer is wiped once decoded.
pub(crate) fn deserialize_secret_bytes<'de, T: TryFromBytes, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    let bytes = Zeroizing::new(<Vec<u8> as serde::Deserialize>::deserialize(deserializer)?);
    T::from_bytes(&bytes).map_err(de::Error::custom)
}
