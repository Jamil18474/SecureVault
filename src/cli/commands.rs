use crate::crypto::PasswordGenerator;
use crate::models::{PasswordConfig, PasswordEntry};
use crate::storage::Vault;
use anyhow::Result;
use colored::*;
use dialoguer::{theme::ColorfulTheme, Password, Input, Select};
use std::path::PathBuf;

pub struct CommandHandler {
    vault_path: PathBuf,
    verbose: bool,
    no_color: bool,
}

impl CommandHandler {
    pub fn new(vault_path: PathBuf, verbose: bool, no_color: bool) -> Self {
        if no_color {
            colored::control::set_override(false);
        }

        Self {
            vault_path,
            verbose,
            no_color,
        }
    }

    pub fn execute(&mut self, command: crate::cli::Command) -> Result<()> {
        use crate::cli::Command::*;

        match command {
            Init => self.init_vault(),
            Add { title, username, password, url, category, generate, length } => {
                self.add_entry(title, username, password, url, category, generate, length)
            },
            List { category, search, detailed } => {
                self.list_entries(category, search, detailed)
            },
            Show { id_or_title, reveal } => {
                self.show_entry(id_or_title, reveal)
            },
            Generate { length, count, symbols, passphrase, words } => {
                self.generate_passwords(length, count, symbols, passphrase, words)
            },
            Search { query } => {
                self.search_entries(query)
            },
            Stats => self.show_stats(),
            Backup { output } => self.create_backup(output),
            Export { output } => self.export_vault(output),
            Import { input } => self.import_vault(input),
            Verify => self.verify_vault(),
            ChangeMaster => self.change_master_password(),
        }
    }

    fn init_vault(&mut self) -> Result<()> {
        self.print_header("🔐 Initialisation de SecureVault");

        let master_password = Password::with_theme(&ColorfulTheme::default())
            .with_prompt("Mot de passe maître")
            .with_confirmation("Confirmer le mot de passe maître", "Les mots de passe ne correspondent pas")
            .interact()?;

        let _vault = Vault::create(&self.vault_path, &master_password)?;

        self.print_success(&format!("✅ Coffre-fort créé : {}", self.vault_path.display()));
        Ok(())
    }

    fn add_entry(
        &mut self,
        title: Option<String>,
        username: Option<String>,
        password: Option<String>,
        url: Option<String>,
        category: Option<String>,
        generate: bool,
        length: Option<usize>,
    ) -> Result<()> {
        self.print_header("➕ Ajout d'une nouvelle entrée");

        let title = match title {
            Some(t) => t,
            None => Input::with_theme(&ColorfulTheme::default())
                .with_prompt("Titre de l'entrée")
                .interact()?,
        };

        let username = match username {
            Some(u) => u,
            None => Input::with_theme(&ColorfulTheme::default())
                .with_prompt("Nom d'utilisateur")
                .interact()?,
        };

        let password = if generate {
            let config = PasswordConfig {
                length: length.unwrap_or(16),
                include_uppercase: true,
                include_lowercase: true,
                include_numbers: true,
                include_symbols: true,
                exclude_ambiguous: true,
            };
            let generated = PasswordGenerator::generate(&config)?;
            self.print_info(&format!("🔑 Mot de passe généré : {}", generated));
            generated
        } else {
            match password {
                Some(p) => p,
                None => Password::with_theme(&ColorfulTheme::default())
                    .with_prompt("Mot de passe")
                    .interact()?,
            }
        };

        let category = match category {
            Some(c) => c,
            None => {
                let categories = vec!["Personal", "Work", "Finance", "Social", "Development", "Other"];
                let selection = Select::with_theme(&ColorfulTheme::default())
                    .with_prompt("Catégorie")
                    .items(&categories)
                    .default(0)
                    .interact()?;
                categories[selection].to_string()
            }
        };

        let master_password = self.prompt_master_password()?;
        let mut vault = Vault::open(&self.vault_path, &master_password)?;

        let mut entry = PasswordEntry::new(title, username, password, category);

        if let Some(url) = url {
            entry = entry.with_url(url);
        }

        vault.add_entry(entry)?;
        vault.save()?;

        self.print_success("✅ Entrée ajoutée avec succès !");
        Ok(())
    }

    fn list_entries(&mut self, category: Option<String>, search: Option<String>, detailed: bool) -> Result<()> {
        let master_password = self.prompt_master_password()?;
        let vault = Vault::open(&self.vault_path, &master_password)?;

        let entries = match (&category, &search) {
            (Some(cat), Some(query)) => {
                vault.get_by_category(cat).into_iter()
                    .filter(|e| e.title.to_lowercase().contains(&query.to_lowercase()) ||
                        e.username.to_lowercase().contains(&query.to_lowercase()))
                    .collect()
            },
            (Some(cat), None) => vault.get_by_category(cat),
            (None, Some(query)) => vault.search(query),
            (None, None) => vault.list_entries(),
        };

        self.print_header(&format!("📋 Liste des entrées ({} résultats)", entries.len()));

        if entries.is_empty() {
            self.print_info("Aucune entrée trouvée.");
            return Ok(());
        }

        for entry in &entries {
            if detailed {
                self.print_entry_detailed(entry);
            } else {
                self.print_entry_summary(entry);
            }
        }

        Ok(())
    }

    fn show_entry(&mut self, id_or_title: String, reveal: bool) -> Result<()> {
        let master_password = self.prompt_master_password()?;
        let mut vault = Vault::open(&self.vault_path, &master_password)?;

        let entry_id = self.find_entry_id(&vault, &id_or_title)?;

        {
            let entry = vault.get_entry_mut(&entry_id)
                .ok_or_else(|| anyhow::anyhow!("Entrée '{}' introuvable", id_or_title))?;

            self.print_header(&format!("🔍 Détails de l'entrée : {}", entry.title));

            self.print_entry_detailed(entry);

            if reveal {
                println!();
                if self.no_color {
                    println!("🔑 Mot de passe : {}", entry.password);
                } else {
                    println!("{}: {}",
                             "🔑 Mot de passe".bright_yellow().bold(),
                             entry.password.bright_red().bold()
                    );
                }

                let strength = PasswordGenerator::evaluate_strength(&entry.password);
                let entropy = PasswordGenerator::calculate_entropy(&entry.password);

                let strength_text = match strength {
                    crate::models::PasswordStrength::VeryWeak => "🔴 Très Faible".red(),
                    crate::models::PasswordStrength::Weak => "🟠 Faible".yellow(),
                    crate::models::PasswordStrength::Moderate => "🟡 Moyen".bright_yellow(),
                    crate::models::PasswordStrength::Strong => "🟢 Fort".green(),
                    crate::models::PasswordStrength::VeryStrong => "🔒 Très Fort".bright_green(),
                };

                if self.no_color {
                    println!("📊 Force du mot de passe : {:?}", strength);
                    println!("🧮 Entropie : {:.1} bits", entropy);
                } else {
                    println!("{}: {}", "📊 Force".bright_cyan(), strength_text);
                    println!("{}: {:.1} bits", "🧮 Entropie".bright_cyan(), entropy.to_string().bright_white());
                }
            } else {
                self.print_info("💡 Utilisez --reveal pour afficher le mot de passe");
            }

            entry.access();
        }

        vault.save()?;
        Ok(())
    }

    fn generate_passwords(&mut self, length: usize, count: usize, symbols: bool, passphrase: bool, words: Option<usize>) -> Result<()> {
        self.print_header(&format!("🎲 Génération de {} mot(s) de passe", count));

        for i in 1..=count {
            let password = if passphrase {
                let word_count = words.unwrap_or(4);
                PasswordGenerator::generate_passphrase(word_count)?
            } else {
                let config = PasswordConfig {
                    length,
                    include_uppercase: true,
                    include_lowercase: true,
                    include_numbers: true,
                    include_symbols: symbols,
                    exclude_ambiguous: true,
                };
                PasswordGenerator::generate(&config)?
            };

            let strength = PasswordGenerator::evaluate_strength(&password);
            let strength_color = match strength {
                crate::models::PasswordStrength::VeryWeak => "🔴 Très Faible".red(),
                crate::models::PasswordStrength::Weak => "🟠 Faible".yellow(),
                crate::models::PasswordStrength::Moderate => "🟡 Moyen".bright_yellow(),
                crate::models::PasswordStrength::Strong => "🟢 Fort".green(),
                crate::models::PasswordStrength::VeryStrong => "🔒 Très Fort".bright_green(),
            };

            if self.no_color {
                println!("Mot de passe {}: {} ({:?})", i, password, strength);
            } else {
                println!("{} {}: {} ({})",
                         "Mot de passe".bright_cyan(),
                         i.to_string().bright_blue(),
                         password.bright_white().bold(),
                         strength_color
                );
            }
        }

        Ok(())
    }

    fn search_entries(&mut self, query: String) -> Result<()> {
        let master_password = self.prompt_master_password()?;
        let vault = Vault::open(&self.vault_path, &master_password)?;

        let results = vault.search(&query);

        self.print_header(&format!("🔍 Résultats de recherche pour \"{}\" ({} trouvé(s))", query, results.len()));

        if results.is_empty() {
            self.print_info("Aucun résultat trouvé.");
        } else {
            for entry in results {
                self.print_entry_summary(entry);
            }
        }

        Ok(())
    }

    fn show_stats(&mut self) -> Result<()> {
        let master_password = self.prompt_master_password()?;
        let vault = Vault::open(&self.vault_path, &master_password)?;

        let stats = vault.get_stats();

        self.print_header("📊 Statistiques du coffre-fort");

        if self.no_color {
            println!("Total d'entrées: {}", stats.total_entries);
            println!("Nombre de catégories: {}", stats.categories.len());
            println!("Force moyenne: {:.1}", stats.average_password_strength);
        } else {
            println!("{}: {}", "Total d'entrées".bright_cyan(), stats.total_entries.to_string().bright_white());
            println!("{}: {}", "Nombre de catégories".bright_cyan(), stats.categories.len().to_string().bright_white());
            println!("{}: {:.1}", "Force moyenne".bright_cyan(), stats.average_password_strength.to_string().bright_white());
        }

        if !stats.categories.is_empty() {
            println!();
            if self.no_color {
                println!("📂 Répartition par catégories:");
            } else {
                println!("{}:", "📂 Répartition par catégories".bright_yellow());
            }

            for (category, count) in &stats.categories {
                if self.no_color {
                    println!("  • {}: {}", category, count);
                } else {
                    println!("  • {}: {}", category.bright_blue(), count.to_string().bright_white());
                }
            }
        }

        Ok(())
    }

    fn create_backup(&mut self, output: Option<PathBuf>) -> Result<()> {
        let master_password = self.prompt_master_password()?;
        let vault = Vault::open(&self.vault_path, &master_password)?;

        let backup_path = output.unwrap_or_else(|| {
            let timestamp = chrono::Utc::now().format("%Y%m%d_%H%M%S");
            PathBuf::from(format!("backup_securevault_{}.sv", timestamp))
        });

        vault.create_backup(&backup_path)?;
        self.print_success(&format!("✅ Sauvegarde créée : {}", backup_path.display()));

        Ok(())
    }

    fn export_vault(&mut self, output: PathBuf) -> Result<()> {
        self.print_header("📤 Export des données");

        let master_password = self.prompt_master_password()?;
        let vault = Vault::open(&self.vault_path, &master_password)?;

        let entries = vault.list_entries();
        if entries.is_empty() {
            self.print_info("⚠️  Aucune entrée à exporter");
            return Ok(());
        }

        vault.export_to_json(&output)?;

        self.print_success(&format!("✅ Export JSON créé : {}", output.display()));
        self.print_success(&format!("📊 {} entrées exportées", entries.len()));

        println!();
        self.print_warning("⚠️  ATTENTION SÉCURITÉ :");
        self.print_warning("   • Le fichier JSON N'EST PAS chiffré");
        self.print_warning("   • Tous les mots de passe sont en clair");
        self.print_warning("   • Supprimez ce fichier après utilisation");
        self.print_warning("   • Ne le partagez jamais");

        Ok(())
    }

    fn import_vault(&mut self, input: PathBuf) -> Result<()> {
        self.print_header("📥 Import de données");

        if !input.exists() {
            anyhow::bail!("❌ Fichier d'import introuvable : {}", input.display());
        }

        let master_password = self.prompt_master_password()?;
        let mut vault = Vault::open(&self.vault_path, &master_password)?;

        let entries_before = vault.list_entries().len();

        let extension = input.extension().and_then(|s| s.to_str()).unwrap_or("json");
        self.print_info(&format!("📁 Type de fichier détecté : {}", extension.to_uppercase()));

        let imported_count = match extension.to_lowercase().as_str() {
            "csv" => {
                self.print_info("📥 Import depuis CSV...");
                vault.import_from_csv(&input)?
            }
            "json" | _ => {
                self.print_info("📥 Import depuis JSON...");
                vault.import_from_json(&input)?
            }
        };

        if imported_count > 0 {
            vault.save()?;
            let entries_after = vault.list_entries().len();

            self.print_success(&format!("✅ Import terminé avec succès !"));
            self.print_success(&format!("📊 {} nouvelles entrées ajoutées", imported_count));
            self.print_success(&format!("📈 Total : {} → {} entrées", entries_before, entries_after));
        } else {
            self.print_info("ℹ️  Aucune nouvelle entrée importée");
            self.print_info("   (Toutes les entrées existent déjà ou erreurs de format)");
        }

        Ok(())
    }

    fn verify_vault(&mut self) -> Result<()> {
        let master_password = self.prompt_master_password()?;
        let vault = Vault::open(&self.vault_path, &master_password)?;

        vault.verify_integrity()?;
        self.print_success("✅ Intégrité du coffre-fort vérifiée avec succès !");

        Ok(())
    }

    fn change_master_password(&mut self) -> Result<()> {
        self.print_header("🔐 Changement du mot de passe maître");

        let old_password = Password::with_theme(&ColorfulTheme::default())
            .with_prompt("Ancien mot de passe maître")
            .interact()?;

        let new_password = Password::with_theme(&ColorfulTheme::default())
            .with_prompt("Nouveau mot de passe maître")
            .with_confirmation("Confirmer le nouveau mot de passe", "Les mots de passe ne correspondent pas")
            .interact()?;

        let mut vault = Vault::open(&self.vault_path, &old_password)?;
        vault.change_master_password(&old_password, &new_password)?;

        self.print_success("✅ Mot de passe maître changé avec succès !");

        Ok(())
    }

    // Méthodes utilitaires

    fn prompt_master_password(&self) -> Result<String> {
        Password::with_theme(&ColorfulTheme::default())
            .with_prompt("Mot de passe maître")
            .interact()
            .map_err(|e| anyhow::anyhow!("Erreur saisie mot de passe : {}", e))
    }

    fn find_entry_id(&self, vault: &Vault, id_or_title: &str) -> Result<String> {
        if vault.get_entry(id_or_title).is_some() {
            return Ok(id_or_title.to_string());
        }

        let entries = vault.list_entries();
        for entry in entries {
            if entry.title.eq_ignore_ascii_case(id_or_title) {
                return Ok(entry.id.clone());
            }
        }

        let matching_entries: Vec<_> = vault.list_entries()
            .into_iter()
            .filter(|e| e.title.to_lowercase().contains(&id_or_title.to_lowercase()))
            .collect();

        match matching_entries.len() {
            0 => anyhow::bail!("Aucune entrée trouvée pour '{}'", id_or_title),
            1 => Ok(matching_entries[0].id.clone()),
            _ => {
                self.print_warning(&format!("Plusieurs entrées correspondent à '{}' :", id_or_title));
                for entry in &matching_entries {
                    println!("  - {}", entry.title);
                }
                anyhow::bail!("Soyez plus précis dans votre recherche");
            }
        }
    }

    fn print_header(&self, message: &str) {
        if !self.no_color {
            println!("\n{}", message.bright_cyan().bold());
            println!("{}", "─".repeat(60).dimmed());
        } else {
            println!("\n{}", message);
            println!("{}", "─".repeat(60));
        }
    }

    fn print_success(&self, message: &str) {
        if !self.no_color {
            println!("{}", message.bright_green());
        } else {
            println!("{}", message);
        }
    }

    fn print_info(&self, message: &str) {
        if !self.no_color {
            println!("{}", message.bright_blue());
        } else {
            println!("{}", message);
        }
    }

    fn print_warning(&self, message: &str) {
        if !self.no_color {
            println!("{}", message.bright_yellow());
        } else {
            println!("{}", message);
        }
    }

    fn print_entry_summary(&self, entry: &PasswordEntry) {
        if !self.no_color {
            println!("[{}] {} • {} • {}",
                     entry.id[..8].bright_yellow(),
                     entry.title.bright_white().bold(),
                     entry.username.bright_blue(),
                     entry.category.bright_magenta()
            );
        } else {
            println!("[{}] {} • {} • {}",
                     &entry.id[..8],
                     entry.title,
                     entry.username,
                     entry.category
            );
        }
    }

    fn print_entry_detailed(&self, entry: &PasswordEntry) {
        if !self.no_color {
            println!("{}: {}", "🆔 ID".bright_cyan(), entry.id.bright_white());
            println!("{}: {}", "📝 Titre".bright_cyan(), entry.title.bright_white().bold());
            println!("{}: {}", "👤 Utilisateur".bright_cyan(), entry.username.bright_blue());
            println!("{}: {}", "📂 Catégorie".bright_cyan(), entry.category.bright_magenta());

            if let Some(url) = &entry.url {
                println!("{}: {}", "🌐 URL".bright_cyan(), url.bright_green());
            }

            if let Some(notes) = &entry.notes {
                println!("{}: {}", "📋 Notes".bright_cyan(), notes.bright_white());
            }

            println!("{}: {}", "📅 Créé le".bright_cyan(), entry.created_at.format("%d/%m/%Y à %H:%M").to_string().dimmed());
            println!("{}: {}", "✏️  Modifié le".bright_cyan(), entry.updated_at.format("%d/%m/%Y à %H:%M").to_string().dimmed());

            if let Some(accessed) = entry.accessed_at {
                println!("{}: {}", "👁️  Dernier accès".bright_cyan(), accessed.format("%d/%m/%Y à %H:%M").to_string().dimmed());
            }
        } else {
            println!("🆔 ID: {}", entry.id);
            println!("📝 Titre: {}", entry.title);
            println!("👤 Utilisateur: {}", entry.username);
            println!("📂 Catégorie: {}", entry.category);

            if let Some(url) = &entry.url {
                println!("🌐 URL: {}", url);
            }

            if let Some(notes) = &entry.notes {
                println!("📋 Notes: {}", notes);
            }

            println!("📅 Créé le: {}", entry.created_at.format("%d/%m/%Y à %H:%M"));
            println!("✏️  Modifié le: {}", entry.updated_at.format("%d/%m/%Y à %H:%M"));

            if let Some(accessed) = entry.accessed_at {
                println!("👁️  Dernier accès: {}", accessed.format("%d/%m/%Y à %H:%M"));
            }
        }
        println!();
    }
}