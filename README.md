<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/banner-dark.svg">
    <img src="docs/banner-light.svg" alt="share. — partagez vos fichiers depuis votre serveur" width="100%">
  </picture>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-2024-e8590c?style=flat-square&logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/Axum-0.8-1d1b16?style=flat-square" alt="Axum 0.8">
  <img src="https://img.shields.io/badge/SQLite-embarqu%C3%A9-1d1b16?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite embarqué">
  <img src="https://img.shields.io/badge/auto--h%C3%A9berg%C3%A9-oui-e8590c?style=flat-square" alt="Auto-hébergé">
  <img src="https://img.shields.io/badge/Docker-pr%C3%AAt-1d1b16?style=flat-square&logo=docker&logoColor=white" alt="Docker">
</p>

<p align="center">
  <b>Le partage de fichiers, chez vous.</b><br>
  Déposez des fichiers, obtenez un lien, choisissez quand il expire.<br>
  Pas de cloud, pas de pisteur, pas de base de données à installer : un seul exécutable.
</p>

<p align="center">
  <a href="#démarrage-rapide"><b>Démarrage rapide</b></a> ·
  <a href="#2-installation-depuis-le-code-source-recommandée">Installation serveur</a> ·
  <a href="#4-https-avec-nginx">HTTPS avec nginx</a> ·
  <a href="#8-configuration">Configuration</a>
</p>

<br>

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Tableau de bord de share" width="92%">
</p>

## Aperçu

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/share-visitor.png" alt="Page de téléchargement"></td>
    <td width="50%"><img src="docs/screenshots/share-dark.png" alt="Page de téléchargement en mode sombre"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Ce que voit votre destinataire</b> — sans compte, sans pub</sub></td>
    <td align="center"><sub><b>Mode sombre</b> automatique, selon le système</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screenshots/upload.png" alt="Nouveau partage"></td>
    <td><img src="docs/screenshots/password.png" alt="Partage protégé par mot de passe"></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Glisser, déposer, envoyer</b> — reprise auto si la connexion coupe</sub></td>
    <td align="center"><sub><b>Mot de passe</b> optionnel sur chaque partage</sub></td>
  </tr>
</table>

<img align="right" src="docs/screenshots/mobile.png" alt="share sur mobile" width="210">

## Pourquoi share ?

**Vos fichiers restent sur votre machine.** Un NAS, un Raspberry Pi, un VPS à 4 € : share tourne partout où Linux tourne, et rien ne passe par un service tiers.

**Rien à administrer.** Un binaire de 7 Mo, une base SQLite qui se crée toute seule, des migrations appliquées au démarrage. Pas de Node, pas de Postgres, pas de Redis.

**Pensé pour les gros fichiers.** Les envois partent par morceaux de 8 Mo : une coupure Wi-Fi ou un ordinateur mis en veille, et l'envoi reprend là où il s'était arrêté.

**Sécurisé par défaut.** Argon2, protection CSRF, limite de tentatives, CSP stricte, service systemd durci. Les détails sont dans la [section Sécurité](#9-sécurité).

**Une vraie identité.** Un design « papier et encre », lisible et chaleureux, en clair comme en sombre, sur ordinateur comme sur téléphone.

<br clear="right">

## Fonctions

| | |
|---|---|
| **Liens qui s'autodétruisent** | Expiration après 1 heure, 1 jour, 7 jours, 30 jours, ou jamais |
| **Mot de passe** | Optionnel, par partage, avec limite de tentatives |
| **Nombre de téléchargements** | Le lien se ferme tout seul une fois la limite atteinte |
| **Message au destinataire** | Un titre et un mot affichés sur la page de téléchargement |
| **Envoi résistant** | Morceaux de 8 Mo, nouvelles tentatives et reprise automatiques |
| **Multi-utilisateur** | Le premier compte est administrateur et crée les suivants |
| **Ménage automatique** | Partages expirés, épuisés ou abandonnés supprimés du disque |
| **Liens propres** | Adresse réelle de la machine, ou votre domaine via `SHARE_BASE_URL` |

## Sous le capot

```mermaid
flowchart LR
    A["Navigateur"] -- HTTPS --> B["nginx<br/>+ Let's Encrypt"]
    B -- "127.0.0.1:8080" --> C["share<br/>Rust · Axum"]
    C --> D[("SQLite<br/>share.db")]
    C --> E[("Fichiers<br/>uploads/")]
```

| | |
|---|---|
| **Langage** | Rust 2024, environ 1 850 lignes |
| **Web** | Axum 0.8 + Tokio, pages rendues côté serveur avec Askama |
| **Données** | SQLite via sqlx, migrations intégrées |
| **Front** | HTML, CSS et un peu de JavaScript maison : aucune bibliothèque, aucun CDN |
| **Livrable** | Un exécutable unique, gabarits et fichiers statiques inclus dedans |

## Démarrage rapide

Pour essayer sur votre ordinateur (Rust doit être installé) :

```bash
git clone https://github.com/sebus066/share.git
```

```bash
cd share
```

```bash
cargo run --release
```

L'adresse s'affiche dans le terminal : ouvrez-la et créez votre compte administrateur. Pour une installation durable sur un serveur, suivez le guide ci-dessous.

<br>

# Guide d'installation serveur

## Sommaire

1. [Prérequis](#1-prérequis)
2. [Installation depuis le code source (recommandée)](#2-installation-depuis-le-code-source-recommandée)
3. [Installation avec Docker](#3-installation-avec-docker)
4. [HTTPS avec nginx](#4-https-avec-nginx)
5. [Mise à jour](#5-mise-à-jour)
6. [Sauvegarde](#6-sauvegarde)
7. [Désinstallation](#7-désinstallation)
8. [Configuration](#8-configuration)
9. [Sécurité](#9-sécurité)
10. [Dépannage](#10-dépannage)
11. [Développement](#11-développement)

Toutes les commandes se tapent dans un **Terminal** sur le serveur (en SSH par exemple).
Elles sont écrites pour **Debian 12/13 ou Ubuntu 22.04/24.04**, avec un utilisateur qui a les droits `sudo`.

---

## 1. Prérequis

- Un serveur Linux (Debian ou Ubuntu), 1 Go de RAM minimum pour compiler (2 Go conseillés)
- De la place disque pour les fichiers partagés
- Pour le HTTPS : un nom de domaine (par exemple `share.example.com`) qui pointe vers l'IP du serveur, et les ports 80 et 443 ouverts

Connectez-vous au serveur :

```bash
ssh utilisateur@IP-DU-SERVEUR
```

---

## 2. Installation depuis le code source (recommandée)

### 2.1 Installer les outils

```bash
sudo apt update
sudo apt install -y build-essential git curl
```

Installer Rust (dans votre compte utilisateur, pas en root) :

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
```

```bash
. "$HOME/.cargo/env"
```

### 2.2 Télécharger et compiler share

```bash
git clone https://github.com/sebus066/share.git
```

```bash
cd share
```

```bash
cargo build --release
```

La compilation prend quelques minutes. Le résultat est le fichier `target/release/share`.

> Si la compilation s'arrête avec `Killed`, le serveur manque de mémoire : ajoutez un fichier d'échange (swap) de 2 Go et relancez.

### 2.3 Installer le programme et le service

Copier l'exécutable :

```bash
sudo install -m 755 target/release/share /usr/local/bin/share
```

Créer un utilisateur système dédié, avec son dossier de données `/var/lib/share` :

```bash
sudo useradd --system --home-dir /var/lib/share --create-home --shell /usr/sbin/nologin share
```

Installer la configuration :

```bash
sudo install -d -m 750 -o root -g share /etc/share
```

```bash
sudo install -m 640 -o root -g share deploy/share.env /etc/share/share.env
```

Installer et démarrer le service :

```bash
sudo install -m 644 deploy/share.service /etc/systemd/system/share.service
```

```bash
sudo systemctl daemon-reload
```

```bash
sudo systemctl enable --now share
```

### 2.4 Vérifier

```bash
sudo systemctl status share
```

La ligne `Active: active (running)` doit apparaître. L'adresse de l'application s'affiche dans les journaux :

```bash
sudo journalctl -u share -n 20 --no-pager
```

Ouvrez cette adresse (par exemple `http://IP-DU-SERVEUR:8080`) dans un navigateur et **créez tout de suite le compte administrateur** : tant qu'il n'existe pas, la première personne qui ouvre la page peut le créer.

Si un pare-feu est actif (ufw), ouvrez le port pour le réseau local :

```bash
sudo ufw allow 8080/tcp
```

> Sans HTTPS, les mots de passe et les fichiers circulent en clair. C'est acceptable sur un réseau local de confiance ; pour un accès depuis Internet, passez à la [section 4](#4-https-avec-nginx).

---

## 3. Installation avec Docker

Alternative à la section 2 si Docker est déjà installé sur le serveur.

```bash
git clone https://github.com/sebus066/share.git
```

```bash
cd share
```

Ouvrez `docker-compose.yml` et remplacez `IP-DU-SERVEUR` par l'adresse de votre serveur (ou par `https://share.example.com` si vous utilisez nginx) :

```bash
nano docker-compose.yml
```

Puis construisez et démarrez :

```bash
docker compose up -d --build
```

Les données sont dans le dossier `./data`. Pour voir les journaux :

```bash
docker compose logs -f
```

---

## 4. HTTPS avec nginx

nginx reçoit les connexions HTTPS du monde extérieur et les transmet à share, qui n'écoute plus que sur la machine elle-même. Le certificat est fourni gratuitement par Let's Encrypt.

Prérequis : share est installé (section 2 ou 3), et votre nom de domaine pointe vers l'IP du serveur. Dans les commandes ci-dessous, remplacez `share.example.com` par votre domaine.

### 4.1 Configurer share pour fonctionner derrière nginx

```bash
sudo nano /etc/share/share.env
```

Remplacez la ligne `SHARE_BIND=0.0.0.0:8080` par ces quatre lignes :

```
SHARE_BIND=127.0.0.1:8080
SHARE_BASE_URL=https://share.example.com
SHARE_SECURE_COOKIES=true
SHARE_TRUST_PROXY=true
```

- `127.0.0.1` : share n'est plus joignable directement, seulement via nginx
- `SHARE_BASE_URL` : les liens de partage utiliseront votre domaine en HTTPS
- `SHARE_SECURE_COOKIES` : les cookies ne circulent qu'en HTTPS
- `SHARE_TRUST_PROXY` : la limite de tentatives voit l'adresse réelle des visiteurs, transmise par nginx

Redémarrez share :

```bash
sudo systemctl restart share
```

> Avec Docker : mettez les mêmes valeurs dans `docker-compose.yml`, avec `"127.0.0.1:8080:8080"` dans `ports`, puis `docker compose up -d`.

### 4.2 Installer nginx et certbot

```bash
sudo apt install -y nginx certbot python3-certbot-nginx
```

### 4.3 Configurer le site nginx

Depuis le dossier `share` cloné à l'étape 2.2 :

```bash
sudo install -m 644 deploy/share-proxy.conf /etc/nginx/snippets/share-proxy.conf
```

```bash
sudo install -m 644 deploy/nginx-share.conf /etc/nginx/sites-available/share
```

Mettez votre domaine dans le fichier :

```bash
sudo sed -i 's/share.example.com/VOTRE-DOMAINE/' /etc/nginx/sites-available/share
```

Activez le site :

```bash
sudo ln -s /etc/nginx/sites-available/share /etc/nginx/sites-enabled/share
```

Vérifiez la configuration, puis rechargez nginx :

```bash
sudo nginx -t
```

```bash
sudo systemctl reload nginx
```

### 4.4 Ouvrir le pare-feu

Si ufw est actif : ouvrez HTTP et HTTPS, et refermez l'accès direct au port 8080 s'il avait été ouvert.

```bash
sudo ufw allow 'Nginx Full'
```

```bash
sudo ufw delete allow 8080/tcp
```

### 4.5 Obtenir le certificat HTTPS

```bash
sudo certbot --nginx -d share.example.com --redirect
```

Certbot demande une adresse e-mail (pour les alertes d'expiration), installe le certificat et redirige automatiquement le HTTP vers le HTTPS. Le renouvellement est automatique ; pour le tester :

```bash
sudo certbot renew --dry-run
```

### 4.6 Vérifier

Ouvrez `https://share.example.com` : le cadenas doit apparaître. Vérifiez que share n'est plus joignable directement (cette commande doit échouer depuis une autre machine) :

```bash
curl -m 5 http://IP-DU-SERVEUR:8080
```

Option : forcer le HTTPS dans les navigateurs (HSTS). Ajoutez cette ligne dans le bloc `server { listen 443 ... }` créé par certbot dans `/etc/nginx/sites-available/share`, puis `sudo nginx -t && sudo systemctl reload nginx` :

```
add_header Strict-Transport-Security "max-age=31536000" always;
```

---

## 5. Mise à jour

```bash
cd ~/share
```

```bash
git pull
```

```bash
cargo build --release
```

```bash
sudo install -m 755 target/release/share /usr/local/bin/share
```

```bash
sudo systemctl restart share
```

Les migrations de la base sont appliquées automatiquement au démarrage. Avec Docker : `git pull` puis `docker compose up -d --build`.

---

## 6. Sauvegarde

Tout est dans `/var/lib/share` (ou `./data` avec Docker) : la base `share.db` et le dossier `uploads`. Pour une copie cohérente, arrêtez le service le temps de la copie :

```bash
sudo systemctl stop share
```

```bash
sudo tar czf ~/share-sauvegarde-$(date +%F).tar.gz -C /var/lib share
```

```bash
sudo systemctl start share
```

---

## 7. Désinstallation

Arrêter et supprimer le service :

```bash
sudo systemctl disable --now share
```

```bash
sudo rm /etc/systemd/system/share.service /usr/local/bin/share
```

```bash
sudo rm -r /etc/share
```

```bash
sudo systemctl daemon-reload
```

Si vous aviez configuré nginx :

```bash
sudo rm /etc/nginx/sites-enabled/share /etc/nginx/sites-available/share /etc/nginx/snippets/share-proxy.conf
```

```bash
sudo systemctl reload nginx
```

Le certificat peut être supprimé avec `sudo certbot delete --cert-name share.example.com`.

**Attention, étape définitive** : supprimer les données (comptes, partages et tous les fichiers envoyés) et l'utilisateur système. Faites une [sauvegarde](#6-sauvegarde) avant si besoin.

```bash
sudo userdel -r share
```

Enfin, le dossier du code source :

```bash
rm -rf ~/share
```

Avec Docker : `docker compose down` dans le dossier `share`, puis supprimez le dossier (`./data` contient les données).

---

## 8. Configuration

Variables d'environnement, dans `/etc/share/share.env` (installation source) ou `docker-compose.yml` (Docker). Redémarrez après chaque modification.

| Variable | Défaut | Rôle |
|---|---|---|
| `SHARE_BIND` | `0.0.0.0:8080` | Adresse et port d'écoute |
| `SHARE_BASE_URL` | *(IP de la machine)* | Adresse mise dans les liens de partage, par exemple `https://share.example.com`. Sans elle, l'application utilise l'IP de la machine sur le réseau local |
| `SHARE_DATA_DIR` | `./data` | Dossier de la base et des fichiers |
| `SHARE_SECURE_COOKIES` | `false` | `true` derrière HTTPS |
| `SHARE_TRUST_PROXY` | `false` | `true` derrière un reverse proxy, pour que la limite de tentatives voie l'adresse réelle des visiteurs (via `X-Forwarded-For`) |
| `SHARE_MAX_SIZE_MB` | *(aucune)* | Taille maximale d'un partage |
| `RUST_LOG` | `share=info,tower_http=info` | Niveau des journaux |

---

## 9. Sécurité

- Mots de passe hachés avec argon2 ; au plus 4 calculs en parallèle pour éviter la surcharge
- Limite de tentatives :
  - connexion : 10 échecs par adresse et 20 par compte en 15 minutes
  - partage protégé : 10 échecs par adresse et 50 par partage en 15 minutes
  - les compteurs sont en mémoire et repartent à zéro au redémarrage
- Protection CSRF : jeton par session sur chaque action d'un utilisateur connecté, et refus des requêtes venant d'un autre site (en-têtes `Sec-Fetch-Site` / `Origin`)
- Cookies HttpOnly et SameSite=Lax, en-têtes CSP et anti-cadre, liens de partage jamais transmis aux autres sites
- Fichiers toujours servis en pièce jointe ; noms sur disque générés par le serveur
- Service systemd durci : utilisateur dédié, écriture limitée à `/var/lib/share`

Pour une exposition sur Internet, le HTTPS ([section 4](#4-https-avec-nginx)) est indispensable.

---

## 10. Dépannage

| Problème | Solution |
|---|---|
| La page ne s'ouvre pas | `sudo systemctl status share`, puis `sudo journalctl -u share -n 50`. Vérifiez le pare-feu (`sudo ufw status`) |
| « Requête refusée : elle ne provient pas de ce site » | Le navigateur envoie une adresse différente de celle du serveur. Derrière nginx, vérifiez que `share-proxy.conf` transmet bien `Host $host` |
| « Trop de tentatives » | Attendez 15 minutes, ou redémarrez le service : `sudo systemctl restart share` |
| Les liens copiés contiennent une mauvaise adresse | Définissez `SHARE_BASE_URL` |
| Erreur 413 lors d'un envoi derrière nginx | `client_max_body_size` est trop petit : vérifiez que `share-proxy.conf` est bien inclus |
| Port 8080 déjà utilisé | Changez le port dans `SHARE_BIND` (et dans `nginx-share.conf` si besoin) |

---

## 11. Développement

Sur votre poste, avec Rust installé :

```bash
cargo run
```

L'adresse s'affiche au démarrage. Les tests :

```bash
cargo test
```

Structure du code :

- `src/main.rs` : configuration, routes, en-têtes de sécurité, filtre intersite
- `src/auth.rs` : installation, connexion, sessions, jetons CSRF
- `src/ratelimit.rs` : limite de tentatives
- `src/shares.rs` : partages, envoi par morceaux, téléchargement, nettoyage
- `src/admin.rs` : gestion des utilisateurs
- `src/views.rs` et `templates/` : pages HTML (Askama)
- `static/` : CSS, JavaScript, logo
- `migrations/` : schéma SQLite
- `deploy/` : service systemd, configuration et site nginx

---

<p align="center">
  <img src="static/logo.svg" width="36" alt=""><br>
  <sub><b>share.</b> — fait avec Rust, pour garder ses fichiers chez soi.</sub>
</p>
