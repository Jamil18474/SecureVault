use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Key, Nonce,
};
use anyhow::{Context, Result};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use argon2::password_hash::{SaltString, rand_core};
use rand::RngCore;
use zeroize::Zeroize;

pub struct Crypto {
    cipher: Aes256Gcm,
    salt: [u8; 32],
    master_hash: String,
}

impl Crypto {
    pub fn new(master_password: &str) -> Result<Self> {
        let salt = Self::generate_salt();
        let key = Self::derive_key(master_password, &salt)?;
        let master_hash = Self::hash_master_password(master_password)?;

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));

        Ok(Self {
            cipher,
            salt,
            master_hash,
        })
    }

    pub fn from_stored_data(master_password: &str, stored_hash: &str, salt: [u8; 32]) -> Result<Self> {
        // Vérifier le mot de passe avec le hash stocké
        Self::verify_master_password(master_password, stored_hash)?;

        let key = Self::derive_key(master_password, &salt)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));

        Ok(Self {
            cipher,
            salt,
            master_hash: stored_hash.to_string(),
        })
    }

    pub fn from_hash(master_password: &str, stored_hash: &str) -> Result<Self> {
        // Pour compatibilité avec l'ancien code
        let salt = Self::generate_salt(); // On génère un nouveau salt
        Self::from_stored_data(master_password, stored_hash, salt)
    }

    fn generate_salt() -> [u8; 32] {
        let mut salt = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        salt
    }

    fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32]> {
        let argon2 = Argon2::default();

        let mut key_bytes = [0u8; 32];
        argon2.hash_password_into(
            password.as_bytes(),
            salt,
            &mut key_bytes,
        ).map_err(|e| anyhow::anyhow!("Erreur dérivation de clé: {}", e))?;

        Ok(key_bytes)
    }

    pub fn hash_master_password(password: &str) -> Result<String> {
        let salt = SaltString::generate(&mut rand_core::OsRng);
        let argon2 = Argon2::default();

        let password_hash = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| anyhow::anyhow!("Erreur hash mot de passe: {}", e))?;

        Ok(password_hash.to_string())
    }

    fn verify_master_password(password: &str, stored_hash: &str) -> Result<()> {
        let parsed_hash = PasswordHash::new(stored_hash)
            .map_err(|e| anyhow::anyhow!("Format de hash invalide: {}", e))?;

        let argon2 = Argon2::default();
        argon2
            .verify_password(password.as_bytes(), &parsed_hash)
            .map_err(|e| anyhow::anyhow!("Mot de passe maître incorrect: {}", e))?;

        Ok(())
    }

    pub fn encrypt_string(&self, plaintext: &str) -> Result<String> {
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self.cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|e| anyhow::anyhow!("Erreur chiffrement: {}", e))?;

        let mut result = Vec::with_capacity(12 + ciphertext.len());
        result.extend_from_slice(&nonce_bytes);
        result.extend_from_slice(&ciphertext);

        Ok(hex::encode(result))
    }

    pub fn decrypt_string(&self, encrypted_hex: &str) -> Result<String> {
        let encrypted_data = hex::decode(encrypted_hex)
            .context("Données chiffrées invalides (hex)")?;

        if encrypted_data.len() < 12 {
            anyhow::bail!("Données chiffrées trop courtes");
        }

        let (nonce_bytes, ciphertext) = encrypted_data.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);

        let plaintext = self.cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| anyhow::anyhow!("Erreur déchiffrement: {}", e))?;

        String::from_utf8(plaintext)
            .context("Déchiffrement a produit des données UTF-8 invalides")
    }

    pub fn get_salt(&self) -> [u8; 32] {
        self.salt
    }

    pub fn master_hash(&self) -> &str {
        &self.master_hash
    }

    pub fn verify_integrity(&self) -> Result<()> {
        let test_data = "test_integrity_check";
        let encrypted = self.encrypt_string(test_data)?;
        let decrypted = self.decrypt_string(&encrypted)?;

        if decrypted != test_data {
            anyhow::bail!("Échec du test d'intégrité");
        }

        Ok(())
    }
}

// Nettoyage sécurisé de la mémoire
impl Drop for Crypto {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.master_hash.zeroize();
    }
}

// Structure pour les données chiffrées
#[derive(Debug, Clone)]
pub struct EncryptedData {
    pub nonce: String,
    pub ciphertext: String,
    pub version: u32,
}

impl EncryptedData {
    pub fn new(nonce: String, ciphertext: String) -> Self {
        Self {
            nonce,
            ciphertext,
            version: 1,
        }
    }
}