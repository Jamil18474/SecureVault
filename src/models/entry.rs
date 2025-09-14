use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordEntry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String, // SIMPLE STRING - PAS DE SECURITÉ COMPLEXE
    pub url: Option<String>,
    pub notes: Option<String>,
    pub category: String,
    pub tags: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub accessed_at: Option<DateTime<Utc>>,
}

impl PasswordEntry {
    pub fn new(title: String, username: String, password: String, category: String) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4().to_string(),
            title,
            username,
            password,
            url: None,
            notes: None,
            category,
            tags: Vec::new(),
            created_at: now,
            updated_at: now,
            accessed_at: None,
        }
    }

    pub fn with_url(mut self, url: String) -> Self {
        self.url = Some(url);
        self
    }

    pub fn with_notes(mut self, notes: String) -> Self {
        self.notes = Some(notes);
        self
    }

    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags;
        self
    }

    pub fn touch(&mut self) {
        self.accessed_at = Some(Utc::now());
    }

    pub fn access(&mut self) {
        self.touch();
    }

    pub fn update(&mut self) {
        self.updated_at = Utc::now();
    }

    pub fn matches_search(&self, query: &str) -> bool {
        let query = query.to_lowercase();

        self.title.to_lowercase().contains(&query) ||
        self.username.to_lowercase().contains(&query) ||
        self.category.to_lowercase().contains(&query) ||
        self.tags.iter().any(|tag| tag.to_lowercase().contains(&query)) ||
        self.url.as_ref().map_or(false, |url| url.to_lowercase().contains(&query)) ||
        self.notes.as_ref().map_or(false, |notes| notes.to_lowercase().contains(&query))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum PasswordStrength {
    VeryWeak,
    Weak,
    Moderate,
    Strong,
    VeryStrong,
}

#[derive(Debug, Clone)]
pub struct PasswordConfig {
    pub length: usize,
    pub include_uppercase: bool,
    pub include_lowercase: bool,
    pub include_numbers: bool,
    pub include_symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordConfig {
    fn default() -> Self {
        Self {
            length: 16,
            include_uppercase: true,
            include_lowercase: true,
            include_numbers: true,
            include_symbols: true,
            exclude_ambiguous: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultStats {
    pub total_entries: usize,
    pub categories: HashMap<String, usize>,
    pub average_password_strength: f32,
    pub created_at: DateTime<Utc>,
    pub last_modified: DateTime<Utc>,
    pub total_access_count: u64,
    pub oldest_entry: Option<DateTime<Utc>>,
    pub newest_entry: Option<DateTime<Utc>>,
    pub total_tags: usize,
    pub average_password_length: f32,
}