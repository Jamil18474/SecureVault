# SecureVault - Gestionnaire de mots de passe CLI en Rust

Gestionnaire de mots de passe sécurisé en ligne de commande avec chiffrement AES-256-GCM et authentification Argon2.

🚀 Installation

```bash
git clone https://github.com/Jamil18474/SecureVault-Rust.git
cd SecureVault-Rust
cargo build --release
```


⚡ Démarrage rapide
```bash

# Initialiser
./target/release/securevault.exe init

# Ajouter une entrée
./target/release/securevault.exe add --title "GitHub" --username "Jamil18474" --generate

# Lister
./target/release/securevault.exe list

# Voir un mot de passe
./target/release/securevault.exe show "GitHub" --reveal
```
📋 Commandes principales
Commande	Description
init	Créer un nouveau coffre-fort
add	Ajouter une entrée
list	Lister toutes les entrées
show <titre> --reveal	Afficher une entrée
generate	Générer des mots de passe
search <terme>	Rechercher
export --output file.json	Exporter (NON CHIFFRÉ)
import --input file.json	Importer
backup --output file.sv	Sauvegarde chiffrée
🔐 Sécurité

    AES-256-GCM : Chiffrement authentifié
    Argon2id : Hachage résistant aux attaques
    PBKDF2 : 10,000 itérations pour la dérivation de clé
    Sel unique : Par coffre-fort
    Vérification d'intégrité : Automatique

💡 Exemples
Ajout avec génération automatique
bash



Export/Import

# Export
```bash
./target/release/securevault export --output backup.json
```
# Import dans un nouveau coffre-fort

```bash
./target/release/securevault.exe --vault nouveau.sv init
./target/release/securevault.exe --vault nouveau.sv import --input backup.json
```

Recherche

```bash
./target/release/securevault.exe search "github"
./target/release/securevault.exe list --category "Work"
```

Génération de mots de passe


# Génération simple
```bash
./target/release/securevault.exe generate
```

# Génération personnalisée
```bash
./target/release/securevault.exe generate --length 32 --count 3 --symbols
```

⚠️ Avertissements

    Mot de passe maître oublié = Données perdues définitivement
    Export JSON = Non chiffré, supprimez après usage
    Sauvegarde régulière = Obligatoire


Génération de documentation

# Documentation HTML complète
```bash
cargo doc --open
```

# Documentation avec dépendances
```bash
cargo doc --document-private-items --open
```
