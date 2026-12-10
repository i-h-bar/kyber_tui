use super::Dsa;
use crate::asym::CryptoError;
use getrandom::SysRng;
use ml_dsa::signature::Keypair as _;
use ml_dsa::{
    EncodedSignature, Generate, KeyExport, KeyInit, KeySizeUser, Signature, SigningKey,
    VerifyingKey,
};
use zeroize::Zeroizing;

macro_rules! ml_dsa {
    ($name:ident, $params:ty, $doc:literal) => {
        #[doc = $doc]
        ///
        /// Signs with the hedged (randomized) ML-DSA variant, the FIPS 204 default:
        /// fresh OS randomness per signature defends against fault-injection and
        /// side-channel attacks on the signer.
        #[derive(Clone, Copy, Debug, Default)]
        pub struct $name;

        impl Dsa for $name {
            type PublicKey = VerifyingKey<$params>;
            /// Stored as the 32-byte FIPS 204 seed.
            type SecretKey = SigningKey<$params>;

            const PUBLIC_KEY_BYTES: usize =
                <<Self::PublicKey as KeySizeUser>::KeySize as ml_dsa::common::typenum::Unsigned>::USIZE;
            const SECRET_KEY_BYTES: usize =
                <<Self::SecretKey as KeySizeUser>::KeySize as ml_dsa::common::typenum::Unsigned>::USIZE;
            // `EncodedSignature` is a byte array, so its size is its length.
            const SIGNATURE_BYTES: usize = size_of::<EncodedSignature<$params>>();

            fn keypair() -> Result<(Self::PublicKey, Self::SecretKey), CryptoError> {
                let sk = Self::SecretKey::try_generate().map_err(|_| CryptoError::GenerationFailed)?;
                Ok((sk.verifying_key(), sk))
            }

            fn public_key(sk: &Self::SecretKey) -> Self::PublicKey {
                sk.verifying_key()
            }

            /// FIPS 204 caps context strings at 255 bytes.
            const MAX_CONTEXT_BYTES: usize = 255;

            fn sign(
                message: &[u8],
                context: &[u8],
                sk: &Self::SecretKey,
            ) -> Result<Vec<u8>, CryptoError> {
                if context.len() > Self::MAX_CONTEXT_BYTES {
                    return Err(CryptoError::InvalidContext);
                }
                let signature: Signature<$params> = sk
                    .expanded_key()
                    .sign_randomized(message, context, &mut SysRng)
                    .map_err(|_| CryptoError::SigningFailed)?;
                Ok(signature.encode().to_vec())
            }

            fn verify(
                message: &[u8],
                context: &[u8],
                signature: &[u8],
                pk: &Self::PublicKey,
            ) -> Result<(), CryptoError> {
                if context.len() > Self::MAX_CONTEXT_BYTES {
                    return Err(CryptoError::InvalidContext);
                }
                let signature = Signature::<$params>::try_from(signature)
                    .map_err(|_| CryptoError::VerificationFailed)?;
                if pk.verify_with_context(message, context, &signature) {
                    Ok(())
                } else {
                    Err(CryptoError::VerificationFailed)
                }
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

ml_dsa!(
    MlDsa44,
    ml_dsa::MlDsa44,
    "ML-DSA-44 (FIPS 204, NIST security category 2)."
);
ml_dsa!(
    MlDsa65,
    ml_dsa::MlDsa65,
    "ML-DSA-65 (FIPS 204, NIST security category 3)."
);
ml_dsa!(
    MlDsa87,
    ml_dsa::MlDsa87,
    "ML-DSA-87 (FIPS 204, NIST security category 5)."
);
