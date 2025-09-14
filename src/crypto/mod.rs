use crate::models::{PasswordConfig, PasswordStrength};
use anyhow::Result;
use rand::{Rng, thread_rng};

pub struct PasswordGenerator;

impl PasswordGenerator {
    pub fn generate(config: &PasswordConfig) -> Result<String> {
        let mut charset = String::new();

        if config.include_lowercase {
            charset.push_str("abcdefghijklmnopqrstuvwxyz");
        }

        if config.include_uppercase {
            charset.push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        }

        if config.include_numbers {
            charset.push_str("0123456789");
        }

        if config.include_symbols {
            charset.push_str("!@#$%^&*()_+-=");
        }

        if charset.is_empty() {
            anyhow::bail!("Au moins un type de caractère doit être sélectionné");
        }

        let charset_bytes = charset.as_bytes();
        let mut rng = thread_rng();
        let mut password = String::with_capacity(config.length);

        for _ in 0..config.length {
            let idx = rng.gen_range(0..charset_bytes.len());
            password.push(charset_bytes[idx] as char);
        }

        Ok(password)
    }

    pub fn generate_passphrase(word_count: usize) -> Result<String> {
        let words = [
            "apple", "banana", "cherry", "dragon", "eagle", "forest",
            "galaxy", "harbor", "island", "jungle", "kitchen", "lemon",
            "mountain", "nature", "ocean", "planet", "quantum", "river"
        ];

        let mut rng = thread_rng();
        let mut passphrase = Vec::with_capacity(word_count);

        for _ in 0..word_count {
            let idx = rng.gen_range(0..words.len());
            passphrase.push(words[idx]);
        }

        Ok(passphrase.join("-"))
    }

    pub fn evaluate_strength(password: &str) -> PasswordStrength {
        let mut score = 0;

        if password.len() >= 8 { score += 20; }
        if password.len() >= 12 { score += 20; }
        if password.chars().any(|c| c.is_ascii_lowercase()) { score += 15; }
        if password.chars().any(|c| c.is_ascii_uppercase()) { score += 15; }
        if password.chars().any(|c| c.is_ascii_digit()) { score += 15; }
        if password.chars().any(|c| c.is_ascii_punctuation()) { score += 15; }

        match score {
            0..=30 => PasswordStrength::VeryWeak,
            31..=50 => PasswordStrength::Weak,
            51..=70 => PasswordStrength::Moderate,
            71..=90 => PasswordStrength::Strong,
            _ => PasswordStrength::VeryStrong,
        }
    }

    pub fn calculate_entropy(password: &str) -> f64 {
        let mut charset_size = 0;

        if password.chars().any(|c| c.is_ascii_lowercase()) { charset_size += 26; }
        if password.chars().any(|c| c.is_ascii_uppercase()) { charset_size += 26; }
        if password.chars().any(|c| c.is_ascii_digit()) { charset_size += 10; }
        if password.chars().any(|c| c.is_ascii_punctuation()) { charset_size += 32; }

        if charset_size == 0 { return 0.0; }

        (password.len() as f64) * (charset_size as f64).log2()
    }
}

// 🔐 IMPLÉMENTATION CRYPTOGRAPHIQUE SÉCURISÉE
use aes_gcm::{Aes256Gcm, Key, Nonce, KeyInit, aead::Aead};
use argon2::{Argon2, PasswordHasher, PasswordVerifier, PasswordHash};
use argon2::password_hash::{SaltString, rand_core::OsRng};
use sha2::{Sha256, Digest};
use rand::RngCore;

pub struct Crypto {
    cipher: Aes256Gcm,
    master_hash: String,
    salt: [u8; 32],
}

impl Crypto {
    /// Créer un nouveau Crypto avec un mot de passe maître
    pub fn new(master_password: &str) -> Result<Self> {
        // Générer un sel aléatoire pour la dérivation de clé
        let mut salt = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut salt);

        // Hasher le mot de passe maître avec Argon2 (pour la vérification)
        let salt_string = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        let master_hash = argon2
            .hash_password(master_password.as_bytes(), &salt_string)
            .map_err(|e| anyhow::anyhow!("Erreur hash mot de passe : {}", e))?
            .to_string();

        // Dériver la clé de chiffrement depuis le mot de passe et le sel
        let key = Self::derive_key(master_password, &salt)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));

        Ok(Self {
            cipher,
            master_hash,
            salt,
        })
    }

    /// Créer un Crypto depuis des données stockées (ouverture du coffre-fort)
    pub fn from_stored_data(master_password: &str, stored_hash: &str, salt: [u8; 32]) -> Result<Self> {
        // 🔐 VÉRIFICATION CRITIQUE : Vérifier le mot de passe maître
        let parsed_hash = PasswordHash::new(stored_hash)
            .map_err(|e| anyhow::anyhow!("Format de hash invalide : {}", e))?;

        let argon2 = Argon2::default();
        argon2
            .verify_password(master_password.as_bytes(), &parsed_hash)
            .map_err(|_| anyhow::anyhow!("❌ MOT DE PASSE MAÎTRE INCORRECT !"))?;

        println!("✅ Mot de passe maître vérifié avec succès");

        // Si le mot de passe est correct, dériver la clé
        let key = Self::derive_key(master_password, &salt)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));

        Ok(Self {
            cipher,
            master_hash: stored_hash.to_string(),
            salt,
        })
    }

    /// Dériver une clé de 32 bytes depuis le mot de passe et le sel
    fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32]> {
        // Utiliser PBKDF2 avec SHA-256 pour dériver la clé
        let mut key = [0u8; 32];

        // Hash initial
        let mut hasher = Sha256::new();
        hasher.update(password.as_bytes());
        hasher.update(salt);
        hasher.update(b"SecureVault-KDF-v1"); // Constant pour éviter les collisions

        let mut current_hash = hasher.finalize().to_vec();

        // Étirement de clé (10000 itérations pour ralentir les attaques par force brute)
        for _ in 0..10000 {
            let mut hasher = Sha256::new();
            hasher.update(&current_hash);
            hasher.update(password.as_bytes());
            hasher.update(salt);
            current_hash = hasher.finalize().to_vec();
        }

        // Prendre les 32 premiers bytes
        key.copy_from_slice(&current_hash[..32]);

        Ok(key)
    }

    pub fn encrypt_string(&self, plaintext: &str) -> Result<String> {
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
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
            .map_err(|e| anyhow::anyhow!("Données hex invalides : {}", e))?;

        if encrypted_data.len() < 12 {
            anyhow::bail!("Données chiffrées trop courtes");
        }

        let (nonce_bytes, ciphertext) = encrypted_data.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);

        let plaintext = self.cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| anyhow::anyhow!("Erreur déchiffrement (mot de passe incorrect ?) : {}", e))?;

        String::from_utf8(plaintext)
            .map_err(|e| anyhow::anyhow!("Données déchiffrées invalides : {}", e))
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
            anyhow::bail!("Échec du test d'intégrité cryptographique");
        }

        Ok(())
    }
}