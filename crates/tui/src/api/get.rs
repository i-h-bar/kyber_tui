use crate::api::add::NewCredential;
use crate::api::{ApiError, ApiSession};
use crate::ports::services::request::RequestClient;
use contracts::get_credential::{GetCredentialRequest, GetCredentialResponse};
use contracts::token::AuthToken;
use contracts::{GenericRequest, GenericResponse};
use pqcrypto::sym::Symmetric;
use pqcrypto::sym::aes::AesCipher;

impl ApiSession {
    pub async fn get_credential_from_service(
        &mut self,
        service: String,
    ) -> Result<NewCredential, ApiError> {
        let Some(token) = std::mem::take(&mut self.encrypted_auth_token) else {
            log::error!("Not authenticated");
            return Err(ApiError::Authenticate);
        };

        let Some(secret) = self.secret.as_ref() else {
            log::error!("Not authenticated");
            return Err(ApiError::Authenticate);
        };

        let cipher = AesCipher::new(secret);

        let request = GetCredentialRequest { service };
        let request = GenericRequest {
            session_id: self.session_id,
            token,
            body: self
                .key_pair
                .encrypt(&request, &self.server_public_key)
                .map_err(|error| {
                    log::error!("Error encrypting credentials {error:?}");
                    ApiError::Encryption
                })?,
        };

        let response: GenericResponse = self
            .client
            .post("http://localhost:3000/get", &request)
            .await?;

        if let Err(why) = self
            .key_pair
            .decrypt::<AuthToken>(&response.token, &self.server_public_key)
        {
            log::error!("Error decrypting auth token: {why}");
            return Err(ApiError::Authenticate);
        }

        let response: GetCredentialResponse = self
            .key_pair
            .decrypt(&response.body, &self.server_public_key)
            .map_err(|error| {
                log::error!("Error decrypting New credential response: {error:?}");
                ApiError::Authenticate
            })?;

        let decrypt_string = |field: &str, ciphertext: &[u8]| -> Result<String, ApiError> {
            let plaintext = cipher.decrypt(ciphertext).map_err(|error| {
                log::error!("Error decrypting {field}: {error:?}");
                ApiError::Decryption
            })?;
            String::from_utf8(plaintext).map_err(|error| {
                log::error!("Decrypted {field} is not valid UTF-8: {error}");
                ApiError::Decryption
            })
        };

        let service = decrypt_string("service", &response.service)?;
        let username = decrypt_string("username", &response.username)?;
        let password = decrypt_string("password", &response.password)?;
        let notes: Option<Vec<String>> = response.notes.map(|notes| {
            notes
                .iter()
                .filter_map(|note| decrypt_string("note", note).ok())
                .collect()
        });

        Ok(NewCredential {
            service,
            username,
            password,
            notes,
        })
    }
}
