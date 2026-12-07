use super::{Kem, SharedSecret};
use crate::asym::CryptoError;
use pqcrypto_mlkem::{mlkem512, mlkem768, mlkem1024};
use pqcrypto_traits::kem::{Ciphertext as _, SharedSecret as _};

macro_rules! ml_kem {
    ($name:ident, $module:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default)]
        pub struct $name;

        impl Kem for $name {
            type PublicKey = $module::PublicKey;
            type SecretKey = $module::SecretKey;

            const PUBLIC_KEY_BYTES: usize = $module::public_key_bytes();
            const SECRET_KEY_BYTES: usize = $module::secret_key_bytes();
            const CIPHERTEXT_BYTES: usize = $module::ciphertext_bytes();

            fn keypair() -> (Self::PublicKey, Self::SecretKey) {
                $module::keypair()
            }

            fn encapsulate(pk: &Self::PublicKey) -> Result<(SharedSecret, Vec<u8>), CryptoError> {
                let (shared_secret, ciphertext) = $module::encapsulate(pk);
                let shared_secret = shared_secret
                    .as_bytes()
                    .try_into()
                    .map_err(|_| CryptoError::EncapsulationFailed)?;
                Ok((shared_secret, ciphertext.as_bytes().to_vec()))
            }

            fn decapsulate(
                ciphertext: &[u8],
                sk: &Self::SecretKey,
            ) -> Result<SharedSecret, CryptoError> {
                let ciphertext = $module::Ciphertext::from_bytes(ciphertext)
                    .map_err(|_| CryptoError::DecapsulationFailed)?;
                $module::decapsulate(&ciphertext, sk)
                    .as_bytes()
                    .try_into()
                    .map_err(|_| CryptoError::DecapsulationFailed)
            }
        }
    };
}

ml_kem!(
    MlKem512,
    mlkem512,
    "ML-KEM-512 (FIPS 203, NIST security category 1)."
);
ml_kem!(
    MlKem768,
    mlkem768,
    "ML-KEM-768 (FIPS 203, NIST security category 3)."
);
ml_kem!(
    MlKem1024,
    mlkem1024,
    "ML-KEM-1024 (FIPS 203, NIST security category 5)."
);
