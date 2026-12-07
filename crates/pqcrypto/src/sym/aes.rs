use crate::NONCE_BYTES;
use crate::asym::CryptoError;
use crate::sym::Symmetric;
use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::{Aead, OsRng};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

pub struct AesCipher<'a> {
    secret: &'a [u8; 32],
}

impl<'a> Symmetric<'a> for AesCipher<'a> {
    fn new(secret: &'a [u8; 32]) -> Self {
        Self { secret }
    }

    fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let cipher =
            Aes256Gcm::new_from_slice(self.secret).map_err(|_| CryptoError::GenerationFailed)?;
        let mut nonce_bytes = [0u8; NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, data)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let mut stored = nonce_bytes.to_vec();
        stored.extend_from_slice(&ciphertext);
        Ok(stored)
    }

    fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let cipher =
            Aes256Gcm::new_from_slice(self.secret).map_err(|_| CryptoError::GenerationFailed)?;
        // Too short to even hold a nonce: reject rather than panic on untrusted input.
        let (nonce_bytes, ciphertext) = data
            .split_at_checked(NONCE_BYTES)
            .ok_or(CryptoError::DecryptionFailed)?;
        let nonce = Nonce::from_slice(nonce_bytes);

        cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let key = [7u8; 32];
        let cipher = AesCipher::new(&key);
        let stored = cipher.encrypt(b"hunter2").unwrap();
        assert_eq!(cipher.decrypt(&stored).unwrap(), b"hunter2");
    }

    #[test]
    fn short_input_is_an_error_not_a_panic() {
        let key = [7u8; 32];
        let cipher = AesCipher::new(&key);
        for len in [0, 1, NONCE_BYTES - 1, NONCE_BYTES] {
            assert!(cipher.decrypt(&vec![0u8; len]).is_err(), "len {len}");
        }
    }
}
