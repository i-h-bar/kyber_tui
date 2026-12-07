use super::Dsa;
use crate::asym::CryptoError;
use pqcrypto_mldsa::{mldsa44, mldsa65, mldsa87};
use pqcrypto_traits::sign::SignedMessage as _;

macro_rules! ml_dsa {
    ($name:ident, $module:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default)]
        pub struct $name;

        impl Dsa for $name {
            type PublicKey = $module::PublicKey;
            type SecretKey = $module::SecretKey;

            const PUBLIC_KEY_BYTES: usize = $module::public_key_bytes();
            const SECRET_KEY_BYTES: usize = $module::secret_key_bytes();

            fn keypair() -> (Self::PublicKey, Self::SecretKey) {
                $module::keypair()
            }

            fn sign(message: &[u8], sk: &Self::SecretKey) -> Vec<u8> {
                $module::sign(message, sk).as_bytes().to_vec()
            }

            fn open(signed_message: &[u8], pk: &Self::PublicKey) -> Result<Vec<u8>, CryptoError> {
                let signed_message = $module::SignedMessage::from_bytes(signed_message)
                    .map_err(|_| CryptoError::DeserialisationFailed)?;
                $module::open(&signed_message, pk).map_err(|_| CryptoError::VerificationFailed)
            }
        }
    };
}

ml_dsa!(
    MlDsa44,
    mldsa44,
    "ML-DSA-44 (FIPS 204, NIST security category 2)."
);
ml_dsa!(
    MlDsa65,
    mldsa65,
    "ML-DSA-65 (FIPS 204, NIST security category 3)."
);
ml_dsa!(
    MlDsa87,
    mldsa87,
    "ML-DSA-87 (FIPS 204, NIST security category 5)."
);
