use super::{Kem, SharedSecret};
use crate::asym::CryptoError;
use ml_kem::array::typenum::Unsigned;
use ml_kem::{
    Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Generate, KeyExport, KeyInit,
    KeySizeUser, TryKeyInit,
};
use zeroize::Zeroizing;

macro_rules! ml_kem {
    ($name:ident, $params:ty, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default)]
        pub struct $name;

        impl Kem for $name {
            type PublicKey = EncapsulationKey<$params>;
            /// Stored as the 64-byte FIPS 203 seed.
            type SecretKey = DecapsulationKey<$params>;

            const PUBLIC_KEY_BYTES: usize =
                <<Self::PublicKey as KeySizeUser>::KeySize as Unsigned>::USIZE;
            const SECRET_KEY_BYTES: usize =
                <<Self::SecretKey as KeySizeUser>::KeySize as Unsigned>::USIZE;
            const CIPHERTEXT_BYTES: usize =
                <<$params as ml_kem::Kem>::CiphertextSize as Unsigned>::USIZE;

            fn keypair() -> Result<(Self::PublicKey, Self::SecretKey), CryptoError> {
                let sk =
                    Self::SecretKey::try_generate().map_err(|_| CryptoError::GenerationFailed)?;
                Ok((sk.encapsulation_key().clone(), sk))
            }

            fn public_key(sk: &Self::SecretKey) -> Self::PublicKey {
                sk.encapsulation_key().clone()
            }

            fn encapsulate(pk: &Self::PublicKey) -> Result<(SharedSecret, Vec<u8>), CryptoError> {
                let (ciphertext, shared_secret) = pk.encapsulate();
                Ok((shared_secret.into(), ciphertext.to_vec()))
            }

            fn decapsulate(
                ciphertext: &[u8],
                sk: &Self::SecretKey,
            ) -> Result<SharedSecret, CryptoError> {
                sk.decapsulate_slice(ciphertext)
                    .map(Into::into)
                    .map_err(|_| CryptoError::DecapsulationFailed)
            }

            fn public_key_to_bytes(pk: &Self::PublicKey) -> Vec<u8> {
                pk.to_bytes().to_vec()
            }

            fn public_key_from_bytes(bytes: &[u8]) -> Result<Self::PublicKey, CryptoError> {
                Self::PublicKey::new_from_slice(bytes)
                    .map_err(|_| CryptoError::DeserialisationFailed)
            }

            fn secret_key_to_bytes(sk: &Self::SecretKey) -> Zeroizing<Vec<u8>> {
                let seed = Zeroizing::new(sk.to_bytes());
                Zeroizing::new(seed.to_vec())
            }

            fn secret_key_from_bytes(bytes: &[u8]) -> Result<Self::SecretKey, CryptoError> {
                Self::SecretKey::new_from_slice(bytes)
                    .map_err(|_| CryptoError::DeserialisationFailed)
            }
        }
    };
}

ml_kem!(
    MlKem512,
    ml_kem::MlKem512,
    "ML-KEM-512 (FIPS 203, NIST security category 1)."
);
ml_kem!(
    MlKem768,
    ml_kem::MlKem768,
    "ML-KEM-768 (FIPS 203, NIST security category 3)."
);
ml_kem!(
    MlKem1024,
    ml_kem::MlKem1024,
    "ML-KEM-1024 (FIPS 203, NIST security category 5)."
);
