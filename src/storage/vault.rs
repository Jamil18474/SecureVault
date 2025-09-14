use crate::crypto::Crypto;
use crate::models::{PasswordEntry, VaultStats};
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub version: u32,
    pub created_at: String,
    pub master_hash: String,
    pub salt: [u8; 32],
    pub entries: Vec<SerializedEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializedEntry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password_encrypted: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub category: String,
    pub tags: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
    pub accessed_at: Option<String>,
}

// Structure pour l'import JSON
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportEntry {
    pub id: Option<String>,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub category: Option<String>,
    pub tags: Option<Vec<String>>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub accessed_at: Option<String>,
}

pub struct Vault {
    entries: HashMap<String, PasswordEntry>,
    crypto: Crypto,
    vault_path: std::path::PathBuf,
    stats: VaultStats,
}

impl Vault {
    pub fn create<P: AsRef<Path>>(path: P, master_password: &str) -> Result<Self> {
        let crypto = Crypto::new(master_password)?;
        let vault_path = path.as_ref().to_path_buf();

        let vault = Self {
            entries: HashMap::new(),
            crypto,
            vault_path,
            stats: VaultStats::default(),
        };

        vault.save()?;
        println!("🔐 Coffre-fort sécurisé créé avec succès");
        Ok(vault)
    }

    pub fn open<P: AsRef<Path>>(path: P, master_password: &str) -> Result<Self> {
        let vault_path = path.as_ref().to_path_buf();

        if !vault_path.exists() {
            anyhow::bail!("❌ Coffre-fort introuvable : {}", vault_path.display());
        }

        let content = std::fs::read_to_string(&vault_path)
            .with_context(|| format!("Impossible de lire le coffre-fort: {}", vault_path.display()))?;

        let vault_file: VaultFile = serde_json::from_str(&content)
            .context("❌ Format de coffre-fort invalide ou corrompu")?;

        println!("🔍 Vérification du mot de passe maître...");

        let crypto = Crypto::from_stored_data(master_password, &vault_file.master_hash, vault_file.salt)?;

        let mut entries = HashMap::new();

        for serialized_entry in vault_file.entries {
            let password_decrypted = crypto.decrypt_string(&serialized_entry.password_encrypted)
                .with_context(|| format!("❌ Impossible de déchiffrer l'entrée: {} (mot de passe incorrect ?)", serialized_entry.title))?;

            let entry = PasswordEntry {
                id: serialized_entry.id.clone(),
                title: serialized_entry.title,
                username: serialized_entry.username,
                password: password_decrypted,
                url: serialized_entry.url,
                notes: serialized_entry.notes,
                category: serialized_entry.category,
                tags: serialized_entry.tags,
                created_at: serialized_entry.created_at.parse().unwrap_or_else(|_| Utc::now()),
                updated_at: serialized_entry.updated_at.parse().unwrap_or_else(|_| Utc::now()),
                accessed_at: serialized_entry.accessed_at.and_then(|s| s.parse().ok()),
            };

            entries.insert(entry.id.clone(), entry);
        }

        let stats = Self::calculate_stats(&entries);
        println!("✅ Coffre-fort ouvert avec succès ({} entrées)", entries.len());

        Ok(Self {
            entries,
            crypto,
            vault_path,
            stats,
        })
    }

    pub fn add_entry(&mut self, entry: PasswordEntry) -> Result<()> {
        self.entries.insert(entry.id.clone(), entry);
        self.update_stats();
        Ok(())
    }

    pub fn get_entry(&self, id: &str) -> Option<&PasswordEntry> {
        self.entries.get(id)
    }

    pub fn get_entry_mut(&mut self, id: &str) -> Option<&mut PasswordEntry> {
        self.entries.get_mut(id)
    }

    pub fn list_entries(&self) -> Vec<&PasswordEntry> {
        self.entries.values().collect()
    }

    pub fn get_by_category(&self, category: &str) -> Vec<&PasswordEntry> {
        self.entries
            .values()
            .filter(|entry| entry.category.eq_ignore_ascii_case(category))
            .collect()
    }

    pub fn search(&self, query: &str) -> Vec<&PasswordEntry> {
        self.entries
            .values()
            .filter(|entry| entry.matches_search(query))
            .collect()
    }

    pub fn save(&self) -> Result<()> {
        let mut serialized_entries = Vec::new();

        for entry in self.entries.values() {
            let password_encrypted = self.crypto.encrypt_string(&entry.password)?;

            let serialized_entry = SerializedEntry {
                id: entry.id.clone(),
                title: entry.title.clone(),
                username: entry.username.clone(),
                password_encrypted,
                url: entry.url.clone(),
                notes: entry.notes.clone(),
                category: entry.category.clone(),
                tags: entry.tags.clone(),
                created_at: entry.created_at.to_rfc3339(),
                updated_at: entry.updated_at.to_rfc3339(),
                accessed_at: entry.accessed_at.map(|dt| dt.to_rfc3339()),
            };

            serialized_entries.push(serialized_entry);
        }

        let vault_file = VaultFile {
            version: 1,
            created_at: Utc::now().to_rfc3339(),
            master_hash: self.crypto.master_hash().to_string(),
            salt: self.crypto.get_salt(),
            entries: serialized_entries,
        };

        let content = serde_json::to_string_pretty(&vault_file)
            .context("Erreur de sérialisation")?;

        std::fs::write(&self.vault_path, content)
            .with_context(|| format!("Impossible d'écrire dans: {}", self.vault_path.display()))?;

        Ok(())
    }

    pub fn get_stats(&self) -> &VaultStats {
        &self.stats
    }

    pub fn verify_integrity(&self) -> Result<()> {
        self.crypto.verify_integrity()
    }

    pub fn change_master_password(&mut self, _old_password: &str, new_password: &str) -> Result<()> {
        let new_crypto = Crypto::new(new_password)?;
        self.crypto = new_crypto;
        self.save()?;
        Ok(())
    }

    pub fn create_backup<P: AsRef<Path>>(&self, backup_path: P) -> Result<()> {
        std::fs::copy(&self.vault_path, backup_path)?;
        Ok(())
    }

    // 📤 EXPORT en format compatible JSON
    pub fn export_to_json<P: AsRef<Path>>(&self, output_path: P) -> Result<()> {
        let export_entries: Vec<ImportEntry> = self.entries.values()
            .map(|entry| ImportEntry {
                id: Some(entry.id.clone()),
                title: entry.title.clone(),
                username: entry.username.clone(),
                password: entry.password.clone(),
                url: entry.url.clone(),
                notes: entry.notes.clone(),
                category: Some(entry.category.clone()),
                tags: Some(entry.tags.clone()),
                created_at: Some(entry.created_at.to_rfc3339()),
                updated_at: Some(entry.updated_at.to_rfc3339()),
                accessed_at: entry.accessed_at.map(|dt| dt.to_rfc3339()),
            })
            .collect();

        let export_data = serde_json::json!({
            "version": "1.0",
            "exported_at": Utc::now().to_rfc3339(),
            "exported_by": "SecureVault",
            "entries": export_entries
        });

        let content = serde_json::to_string_pretty(&export_data)?;
        std::fs::write(output_path, content)?;
        Ok(())
    }

    // 📥 IMPORT depuis JSON
    pub fn import_from_json<P: AsRef<Path>>(&mut self, input_path: P) -> Result<usize> {
        let content = std::fs::read_to_string(input_path)
            .context("❌ Impossible de lire le fichier d'import")?;

        let import_entries = if let Ok(export_data) = serde_json::from_str::<serde_json::Value>(&content) {
            // Format SecureVault avec structure complète
            if let Some(entries_array) = export_data.get("entries") {
                serde_json::from_value::<Vec<ImportEntry>>(entries_array.clone())
                    .context("❌ Format d'export SecureVault invalide")?
            } else {
                // Essayer comme array direct d'entrées
                serde_json::from_str::<Vec<ImportEntry>>(&content)
                    .context("❌ Impossible de parser le JSON comme array d'entrées")?
            }
        } else {
            // Dernière tentative : format array simple
            serde_json::from_str::<Vec<ImportEntry>>(&content)
                .context("❌ Format JSON non reconnu")?
        };

        let mut imported_count = 0;
        let mut skipped_count = 0;
        let mut error_count = 0;

        println!("📥 Import en cours de {} entrées...", import_entries.len());

        for import_entry in import_entries {
            match self.process_import_entry(import_entry) {
                Ok(was_new) => {
                    if was_new {
                        imported_count += 1;
                    } else {
                        skipped_count += 1;
                    }
                }
                Err(e) => {
                    error_count += 1;
                    eprintln!("⚠️  Erreur lors de l'import d'une entrée : {}", e);
                }
            }
        }

        if imported_count > 0 {
            self.update_stats();
        }

        // Rapport d'import
        println!("📊 Rapport d'import :");
        println!("  ✅ Importées : {}", imported_count);
        if skipped_count > 0 {
            println!("  ⏭️  Ignorées (doublons) : {}", skipped_count);
        }
        if error_count > 0 {
            println!("  ❌ Erreurs : {}", error_count);
        }

        Ok(imported_count)
    }

    // 📥 IMPORT depuis CSV - MÉTHODE AJOUTÉE
    pub fn import_from_csv<P: AsRef<Path>>(&mut self, input_path: P) -> Result<usize> {
        let content = std::fs::read_to_string(input_path)
            .context("❌ Impossible de lire le fichier CSV")?;

        // Parser CSV basique sans dépendance externe
        let lines: Vec<&str> = content.lines().collect();

        if lines.is_empty() {
            anyhow::bail!("❌ Fichier CSV vide");
        }

        // Analyser l'en-tête pour détecter le format
        let header = lines[0].to_lowercase();
        let mut imported_count = 0;

        println!("📥 Import CSV détecté - Analyse de {} lignes...", lines.len() - 1);

        for (line_num, line) in lines.iter().skip(1).enumerate() {
            if line.trim().is_empty() {
                continue;
            }

            match self.parse_csv_line(line, &header) {
                Ok(import_entry) => {
                    match self.process_import_entry(import_entry) {
                        Ok(was_new) => {
                            if was_new {
                                imported_count += 1;
                            }
                        }
                        Err(e) => {
                            eprintln!("⚠️  Ligne {}: {}", line_num + 2, e);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("⚠️  Erreur parsing ligne {} : {}", line_num + 2, e);
                }
            }
        }

        if imported_count > 0 {
            self.update_stats();
        }

        println!("📊 Import CSV terminé : {} entrées importées", imported_count);
        Ok(imported_count)
    }

    // Parseur CSV simple
    fn parse_csv_line(&self, line: &str, header: &str) -> Result<ImportEntry> {
        // Séparer les champs (gestion basique des guillemets)
        let fields: Vec<String> = self.parse_csv_fields(line);

        // Détecter le format basé sur l'en-tête
        if header.contains("name") && header.contains("username") && header.contains("password") {
            // Format LastPass / Standard
            if fields.len() < 3 {
                anyhow::bail!("Ligne CSV incomplète - minimum 3 champs requis");
            }

            let title = fields.get(0).cloned().unwrap_or_else(|| "Entrée sans nom".to_string());
            let username = fields.get(1).cloned().unwrap_or_default();
            let password = fields.get(2).cloned().unwrap_or_default();
            let url = fields.get(3).cloned();
            let category = fields.get(4).cloned().or_else(|| fields.get(5).cloned());
            let notes = fields.get(6).cloned();

            if username.is_empty() || password.is_empty() {
                anyhow::bail!("Username ou password manquant");
            }

            Ok(ImportEntry {
                id: None,
                title: if title.is_empty() { "Entrée importée".to_string() } else { title },
                username,
                password,
                url,
                notes,
                category,
                tags: None,
                created_at: None,
                updated_at: None,
                accessed_at: None,
            })
        } else {
            // Format générique : assumé titre,username,password,url,category
            if fields.len() < 3 {
                anyhow::bail!("Format CSV non reconnu ou ligne incomplète");
            }

            Ok(ImportEntry {
                id: None,
                title: fields[0].clone(),
                username: fields[1].clone(),
                password: fields[2].clone(),
                url: fields.get(3).cloned(),
                category: fields.get(4).cloned(),
                notes: fields.get(5).cloned(),
                tags: None,
                created_at: None,
                updated_at: None,
                accessed_at: None,
            })
        }
    }

    // Parseur de champs CSV basique
    fn parse_csv_fields(&self, line: &str) -> Vec<String> {
        let mut fields = Vec::new();
        let mut current_field = String::new();
        let mut in_quotes = false;
        let mut chars = line.chars().peekable();

        while let Some(ch) = chars.next() {
            match ch {
                '"' if !in_quotes => {
                    in_quotes = true;
                }
                '"' if in_quotes => {
                    // Vérifier si c'est une double quote échappée
                    if chars.peek() == Some(&'"') {
                        current_field.push('"');
                        chars.next(); // Consommer la deuxième quote
                    } else {
                        in_quotes = false;
                    }
                }
                ',' if !in_quotes => {
                    fields.push(current_field.trim().to_string());
                    current_field.clear();
                }
                _ => {
                    current_field.push(ch);
                }
            }
        }

        // Ajouter le dernier champ
        fields.push(current_field.trim().to_string());

        fields
    }

    fn process_import_entry(&mut self, import_entry: ImportEntry) -> Result<bool> {
        // Validation
        if import_entry.title.trim().is_empty() {
            anyhow::bail!("Titre vide");
        }
        if import_entry.username.trim().is_empty() {
            anyhow::bail!("Nom d'utilisateur vide");
        }
        if import_entry.password.trim().is_empty() {
            anyhow::bail!("Mot de passe vide");
        }

        // Générer un ID unique
        let entry_id = import_entry.id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

        // Vérifier les doublons
        let already_exists = self.entries.contains_key(&entry_id) ||
            self.entries.values().any(|e| {
                e.title.eq_ignore_ascii_case(&import_entry.title) &&
                    e.username.eq_ignore_ascii_case(&import_entry.username)
            });

        if already_exists {
            return Ok(false); // Doublon
        }

        // Créer l'entrée
        let now = Utc::now();
        let entry = PasswordEntry {
            id: entry_id,
            title: import_entry.title,
            username: import_entry.username,
            password: import_entry.password,
            url: import_entry.url,
            notes: import_entry.notes,
            category: import_entry.category.unwrap_or_else(|| "Imported".to_string()),
            tags: import_entry.tags.unwrap_or_default(),
            created_at: import_entry.created_at.and_then(|s| s.parse().ok()).unwrap_or(now),
            updated_at: import_entry.updated_at.and_then(|s| s.parse().ok()).unwrap_or(now),
            accessed_at: import_entry.accessed_at.and_then(|s| s.parse().ok()),
        };

        // Valider et ajouter
        Self::validate_entry(&entry)?;
        self.entries.insert(entry.id.clone(), entry);

        Ok(true)
    }

    pub fn validate_entry(entry: &PasswordEntry) -> Result<()> {
        if entry.title.trim().is_empty() {
            anyhow::bail!("Le titre ne peut pas être vide");
        }
        if entry.username.trim().is_empty() {
            anyhow::bail!("Le nom d'utilisateur ne peut pas être vide");
        }
        if entry.password.trim().is_empty() {
            anyhow::bail!("Le mot de passe ne peut pas être vide");
        }
        Ok(())
    }

    fn update_stats(&mut self) {
        self.stats = Self::calculate_stats(&self.entries);
    }

    fn calculate_stats(entries: &HashMap<String, PasswordEntry>) -> VaultStats {
        let mut categories: HashMap<String, usize> = HashMap::new();

        for entry in entries.values() {
            *categories.entry(entry.category.clone()).or_insert(0) += 1;
        }

        VaultStats {
            total_entries: entries.len(),
            categories,
            average_password_strength: 75.0,
            created_at: Utc::now(),
            last_modified: Utc::now(),
            total_access_count: 0,
            oldest_entry: None,
            newest_entry: None,
            total_tags: 0,
            average_password_length: 12.0,
        }
    }
}