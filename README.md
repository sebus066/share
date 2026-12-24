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
  <a href="#3-installation-avec-docker"><img src="https://img.shields.io/badge/Docker-amd64%20%7C%20arm64-1d1b16?style=flat-square&logo=docker&logoColor=white" alt="Docker amd64 | arm64"></a>
</p>

<p align="center">
  <b>Le partage de fichiers, chez vous.</b><br>
  Déposez des fichiers, obtenez un lien, choisissez quand il expire.<br>
  Pas de service tiers, pas de pisteur, pas de base de données à installer : un seul exécutable.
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

**Chiffré de bout en bout, si vous le voulez.** Les fichiers sont chiffrés dans votre navigateur avant l'envoi, avec l'algorithme de votre choix. Le serveur ne stocke que du charabia : même son administrateur ne peut pas les lire.

**Sécurisé par défaut.** Argon2, protection CSRF, limite de tentatives, CSP stricte, service systemd durci. Les détails sont dans la [section Sécurité](#9-sécurité).

**Une vraie identité.** Un design « papier et encre », lisible et chaleureux, en clair comme en sombre, sur ordinateur comme sur téléphone.

<br clear="right">

## Fonctions

| | |
|---|---|
| **Liens qui s'autodétruisent** | Expiration après 1 heure, 1 jour, 7 jours, 30 jours, ou jamais |
| **Chiffrement de bout en bout** | AES-256-GCM, ChaCha20-Poly1305 ou AES-128-GCM, au choix ; clé cachée dans le lien ou phrase secrète |
| **Mot de passe** | Optionnel, par partage, avec limite de tentatives |
| **Nombre de téléchargements** | Le lien se ferme tout seul une fois la limite atteinte |
| **Message au destinataire** | Un titre et un mot affichés sur la page de téléchargement |
| **Envoi résistant** | Morceaux de 8 Mo, nouvelles tentatives et reprise automatiques |
| **Multi-utilisateur** | Le premier compte est administrateur et crée les suivants |
| **Confidentialité entre utilisateurs** | L'administrateur voit la liste de tous les partages (propriétaire, taille, état) pour faire le ménage, mais jamais leurs liens ni les noms des fichiers : il ne peut ni les ouvrir ni les télécharger |
| **Espace disque surveillé** | Place restante affichée et mise à jour en continu ; un fichier trop gros pour le disque est refusé avant l'envoi |
| **Ménage automatique** | Partages expirés, épuisés ou abandonnés supprimés du disque, ainsi que tout fichier qui n'appartient plus à aucun partage |
| **Cloud personnel** | Dossiers, glisser-déposer, historique des versions, aperçus d'images ; tout est chiffré dans le navigateur ([détails](#cloud-personnel)) |
| **Partage avec des personnes** | Envoi à d'autres comptes du serveur, sans lien à transmettre ; une adresse sans compte reçoit un lien d'invitation |
| **Mise à jour depuis l'application** | Un bouton dans l'administration met share à jour (installation Docker, voir [section 5.1](#51-mise-à-jour-depuis-lapplication)) |
| **Quota par utilisateur** | Espace cloud limité, fixé par l'administrateur |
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
| **Langage** | Rust 2024, environ 3 400 lignes |
| **Web** | Axum 0.8 + Tokio, pages rendues côté serveur avec Askama |
| **Données** | SQLite via sqlx, migrations intégrées |
| **Front** | HTML, CSS et un peu de JavaScript maison : aucune bibliothèque, aucun CDN |
| **Livrable** | Un exécutable unique, gabarits et fichiers statiques inclus dedans |

## Chiffrement de bout en bout

À la création d'un partage, la section **Chiffrement de bout en bout** propose :

| Algorithme | Pour qui |
|---|---|
| **AES-256-GCM** *(recommandé)* | Le standard le plus répandu, accéléré par le processeur : le plus rapide |
| **ChaCha20-Poly1305** | L'alternative moderne (WireGuard, TLS 1.3), indépendante d'AES |
| **AES-128-GCM** | Clé plus courte, sécurité encore largement suffisante |

Et deux façons de transmettre la clé :

- **Cachée dans le lien** : la clé est ajoutée après le `#` (`https://…/s/abc123#k=…`). Les navigateurs n'envoient jamais cette partie au serveur. Qui a le lien complet peut ouvrir les fichiers.
- **Phrase secrète** : la clé est tirée d'une phrase (PBKDF2-SHA256, 600 000 itérations) que vous envoyez par un autre canal (SMS, téléphone). Le lien seul ne suffit pas. Un bouton génère une phrase solide.

Ce qui est chiffré : le contenu des fichiers, leurs noms et le message au destinataire. Ce qui ne l'est pas : le nom du partage, la taille et le nombre des fichiers, les dates.

<details>
<summary><b>Détails techniques</b></summary>

- Tout se passe dans le navigateur : `static/crypto.js`, sans aucune bibliothèque externe. AES-GCM passe par Web Crypto ; ChaCha20-Poly1305 (RFC 8439) est implémenté dans ce fichier et vérifié contre les vecteurs de la RFC et contre Node.js.
- Chaque fichier est découpé en morceaux de 8 Mo chiffrés et authentifiés séparément. L'envoi reprend donc toujours après une coupure, et le téléchargement se déchiffre au fil de l'eau.
- Le nonce de chaque morceau contient le numéro du fichier et du morceau ; le dernier morceau est marqué, ce qui détecte un fichier tronqué, réordonné ou modifié.
- Une valeur de contrôle chiffrée permet d'annoncer « phrase incorrecte » avant de télécharger quoi que ce soit.
- Au-delà de 512 Mo, Chrome et Edge proposent d'enregistrer le fichier directement sur le disque pendant le déchiffrement ; les autres navigateurs le reconstituent en mémoire.
- La clé d'un partage « clé dans le lien » est gardée dans le navigateur de l'expéditeur, pour que « Copier le lien » du tableau de bord donne le lien complet. Depuis un autre appareil, seul le lien copié à la création fonctionne.

</details>

> Le chiffrement n'est proposé qu'en **HTTPS** (ou sur `localhost`) : les navigateurs réservent leurs fonctions cryptographiques aux pages sécurisées, et sans HTTPS la page elle-même pourrait être modifiée en chemin. Voir la [section 4](#4-https-avec-nginx).

## Cloud personnel

Un espace de stockage privé sur votre serveur, chiffré dans votre navigateur. Ouvrez-le avec **Cloud** dans la barre de navigation.

<p align="center">
  <img src="docs/screenshots/cloud.png" alt="Cloud personnel : dossiers et aperçus d'images" width="92%">
</p>

- **Créer le cloud** : choisissez une phrase secrète (12 caractères minimum). Une **phrase de récupération** en cinq groupes s'affiche une seule fois : notez-la. Elle permet de rouvrir le cloud si vous oubliez la phrase secrète.
- **Organiser** : dossiers, affichage en grille ou en liste, glisser-déposer pour déplacer ou importer, menu clic droit (ou « ⋯ » sur téléphone).
- **Versions** : « Ajouter une version » garde l'ancienne. L'historique permet de télécharger ou de supprimer une version.
- **Aperçus** : les images (JPEG, PNG, GIF, WebP) ont une miniature et s'ouvrent en grand. Les images de plus de 25 Mo n'ont pas de miniature.
- **Partager** :
  - **Lien public** : crée une copie chiffrée avec sa propre clé, et affiche un QR code.
  - **Personnes précises** : entrez les identifiants des comptes destinataires, séparés par des virgules. Chacun doit avoir ouvert son cloud une fois. Le partage apparaît dans « Partagé avec moi » ; aucun lien à transmettre.
  - **Adresse e-mail** : une adresse qui correspond à un compte existant fonctionne comme un identifiant. Pour une adresse sans compte, share affiche un **lien d'invitation** à copier et à envoyer vous-même (par e-mail, SMS, etc.). Le lien est valable 14 jours et ne sert qu'une fois. La personne y choisit son nom d'utilisateur et son mot de passe, puis le partage l'attend. Il lui arrive dès que **vous** ouvrez votre cloud après son inscription : votre navigateur lui envoie alors la clé. Le lien n'est affiché qu'une fois ; pour en obtenir un autre, refaites le partage avec la même adresse. Chaque compte peut créer 50 invitations par jour.
- **Expiration** : un dossier n'expire pas par défaut ; un fichier expire au bout de 7 jours. Vous pouvez changer ce choix.
- **Quota** : l'administrateur peut fixer un quota par utilisateur, dans la page Utilisateurs.

Le serveur ne voit que des noms et des contenus chiffrés, ainsi que les tailles et les dates. Il ne connaît ni la phrase secrète, ni la phrase de récupération, ni les clés de déchiffrement.

Points à savoir :

- Si vous perdez la phrase secrète **et** la phrase de récupération, les fichiers ne peuvent plus être lus, même par l'administrateur.
- Les copies faites pour un partage sont préparées dans le navigateur : gardez l'onglet ouvert pendant la préparation d'un gros dossier.
- Un compte connecté peut vérifier si un identifiant existe, en demandant la clé publique d'un autre compte.
- Comme le chiffrement, le cloud n'est proposé qu'en **HTTPS** (ou sur `localhost`).

## Démarrage rapide

Avec Docker, une seule commande (remplacez l'adresse par celle de votre machine) :

```bash
docker run -d --name share -p 8080:8080 -e SHARE_BASE_URL=http://192.168.1.20:8080 -v share-data:/data ghcr.io/sebus066/share:latest
```

Ouvrez `http://192.168.1.20:8080` et créez votre compte administrateur. Pour une installation durable (démarrage automatique, mises à jour, HTTPS), suivez le [guide Docker](#3-installation-avec-docker).

<details>
<summary><b>Sans Docker, depuis le code source</b> (Rust doit être installé)</summary>

```bash
git clone https://github.com/sebus066/share.git
```

```bash
cd share
```

```bash
cargo run --release
```

L'adresse s'affiche dans le terminal.

</details>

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

La méthode la plus simple : une image prête à l'emploi, **rien à compiler**. Elle fonctionne sur les serveurs x86-64 et ARM64 (Raspberry Pi 4 et 5, serveurs ARM).

### 3.1 Installer Docker (si besoin)

Passez cette étape si `docker --version` fonctionne déjà.

```bash
curl -fsSL https://get.docker.com | sudo sh
```

Autorisez votre utilisateur à se servir de Docker sans `sudo` :

```bash
sudo usermod -aG docker $USER
```

Puis déconnectez-vous et reconnectez-vous au serveur pour que ce soit pris en compte.

### 3.2 Lancer share

Créez un dossier pour share et placez-vous dedans :

```bash
mkdir -p ~/share
```

```bash
cd ~/share
```

Téléchargez le fichier de configuration Docker :

```bash
curl -fsSLO https://raw.githubusercontent.com/sebus066/share/master/docker-compose.yml
```

Notez l'adresse IP du serveur (la première affichée) :

```bash
hostname -I
```

Ouvrez le fichier et remplacez `IP-DU-SERVEUR` par cette adresse, par exemple `http://192.168.1.20:8080` (ou par `https://share.example.com` si vous utilisez nginx, [section 4](#4-https-avec-nginx)). Enregistrez avec `Ctrl+O`, `Entrée`, puis quittez avec `Ctrl+X` :

```bash
nano docker-compose.yml
```

Démarrez :

```bash
docker compose up -d
```

Docker télécharge l'image et lance share, qui redémarrera tout seul avec le serveur.

### 3.3 Vérifier

```bash
docker compose ps
```

La colonne `STATUS` doit indiquer `healthy` au bout de quelques secondes. Ouvrez l'adresse choisie dans un navigateur et **créez tout de suite le compte administrateur**.

Pour voir les journaux :

```bash
docker compose logs -f
```

> Le chiffrement de bout en bout n'est proposé qu'en HTTPS : sur le réseau local en HTTP, la section est grisée. Ajoutez nginx ([section 4](#4-https-avec-nginx)) ou Nginx Proxy Manager ([section 4.7](#47-variante--nginx-proxy-manager)) pour l'activer.

<details>
<summary><b>Sans docker compose, en une seule commande</b></summary>

```bash
docker run -d --name share --restart unless-stopped -p 8080:8080 -e SHARE_BASE_URL=http://192.168.1.20:8080 -v share-data:/data ghcr.io/sebus066/share:latest
```

Remplacez l'adresse par celle de votre serveur. Mise à jour : `docker pull ghcr.io/sebus066/share:latest`, puis `docker rm -f share` et relancez la même commande (les données restent dans le volume `share-data`).

</details>

### 3.4 Mettre à jour, sauvegarder, désinstaller (Docker)

Toutes ces commandes se lancent dans le dossier `~/share`.

**Mettre à jour** vers la dernière version :

```bash
docker compose pull
```

```bash
docker compose up -d
```

**Sauvegarder** les données (base et fichiers) dans une archive du dossier courant :

```bash
docker compose stop
```

```bash
docker run --rm --volumes-from share -v "$PWD":/sauvegarde debian:trixie-slim tar czf /sauvegarde/share-sauvegarde-$(date +%F).tar.gz -C /data .
```

```bash
docker compose start
```

**Restaurer** une sauvegarde (remplacez la date) :

```bash
docker compose stop
```

```bash
docker run --rm --volumes-from share -v "$PWD":/sauvegarde debian:trixie-slim sh -c "rm -rf /data/* && tar xzf /sauvegarde/share-sauvegarde-2026-12-05.tar.gz -C /data"
```

```bash
docker compose start
```

**Désinstaller** en gardant les données :

```bash
docker compose down
```

**Attention, étape définitive** : supprimer aussi toutes les données (comptes, partages, fichiers) :

```bash
docker compose down -v
```

<details>
<summary><b>Construire l'image soi-même</b></summary>

Pour une version modifiée du code, ou sans passer par ghcr.io :

```bash
git clone https://github.com/sebus066/share.git
```

```bash
cd share
```

```bash
docker build -t ghcr.io/sebus066/share:latest .
```

Puis `docker compose up -d` comme ci-dessus : Docker utilise l'image construite sur la machine. Comptez quelques minutes de compilation.

</details>

<details>
<summary><b>Garder les données dans un dossier plutôt qu'un volume</b></summary>

Remplacez `share-data:/data` par `./data:/data` dans `docker-compose.yml`, puis donnez le dossier à l'utilisateur du conteneur (identifiant 10001) avant de démarrer :

```bash
mkdir -p data && sudo chown 10001:10001 data
```

</details>

<details>
<summary><b>Ajouter un disque externe au Cloud partagé</b></summary>

Chaque disque est monté dans un sous-dossier de `/mnt/share-disques` sur le serveur (par exemple `/mnt/share-disques/SSD`) ; le nom du sous-dossier est celui affiché dans share. Le disque apparaît chez l'administrateur, qui peut le partager comme un dossier.

Une fois le disque monté, préparez-le. Le fichier `.share-disque` prouve à share que le disque est bien là : s'il est débranché, share refuse d'écrire au lieu de remplir le disque interne.

```bash
sudo touch /mnt/share-disques/SSD/.share-disque && sudo chown 10001:10001 /mnt/share-disques/SSD
```

Dans `docker-compose.yml`, ajoutez au service `share` :

```yaml
    environment:
      SHARE_DISKS_DIR: "/disques"
    volumes:
      - /mnt/share-disques:/disques:rslave
```

Puis `docker compose up -d share`. Les sauvegardes de la [section 3.4](#34-mettre-à-jour-sauvegarder-désinstaller-docker) ne contiennent pas les disques externes.

</details>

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


### 4.7 Variante : Nginx Proxy Manager

Si [Nginx Proxy Manager](https://nginxproxymanager.com) (NPM) tourne déjà dans Docker sur le serveur, il remplace les étapes 4.1 à 4.6. share se branche sur le réseau Docker de NPM et n'ouvre aucun port : on y accède par un nom, par exemple `http://share.lan`.

**1. Trouver le réseau Docker de NPM.** Repérez le nom du conteneur NPM, puis ses réseaux :

```bash
docker ps --format '{{.Names}}'
```

```bash
docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' NOM-DU-CONTENEUR-NPM
```

Le nom affiché ressemble à `npm_default` ou `nginx-proxy-manager_default`.

**2. Lancer share sur ce réseau.** Dans le dossier `~/share` (si share tournait déjà avec le fichier standard, arrêtez-le d'abord avec `docker compose down` : les données sont conservées) :

```bash
curl -fsSL -o docker-compose.yml https://raw.githubusercontent.com/sebus066/share/master/deploy/docker-compose.npm.yml
```

Remplacez `NOM-DU-RESEAU-NPM` par le réseau trouvé, et `share.lan` par le nom voulu :

```bash
nano docker-compose.yml
```

```bash
docker compose up -d
```

**3. Créer le Proxy Host dans NPM** (interface sur `http://IP-DU-SERVEUR:81`), menu *Hosts › Proxy Hosts › Add Proxy Host* :

| Champ | Valeur |
|---|---|
| Domain Names | `share.lan` |
| Scheme | `http` |
| Forward Hostname / IP | `share` |
| Forward Port | `8080` |
| Block Common Exploits | activé |

Dans l'onglet **Advanced**, collez ces réglages (envois par morceaux et longs téléchargements) puis enregistrez :

```
client_max_body_size 16m;
proxy_request_buffering off;
proxy_read_timeout 300s;
proxy_send_timeout 300s;
```

**4. Faire connaître le nom `share.lan`** aux appareils du réseau, au choix :

- dans le DNS local de votre box ou de Pi-hole / AdGuard Home : `share.lan` → IP du serveur ;
- ou, sur chaque ordinateur, une ligne `192.168.1.20 share.lan` dans le fichier `hosts` (`/etc/hosts` sur Mac et Linux, `C:\Windows\System32\drivers\etc\hosts` sur Windows).

Évitez les noms en `.local`, réservés à la découverte automatique (mDNS). Ouvrez ensuite `http://share.lan` et créez le compte administrateur.

<details>
<summary><b>HTTPS sur le réseau local, pour activer le chiffrement de bout en bout</b></summary>

Let's Encrypt ne délivre pas de certificat pour un nom comme `share.lan`. La solution : un sous-domaine gratuit [DuckDNS](https://www.duckdns.org) qui pointe vers l'**IP locale** du serveur, et un certificat obtenu par « défi DNS ». Aucun port n'est ouvert sur Internet.

1. Sur duckdns.org, créez un sous-domaine (par exemple `monshare.duckdns.org`) et donnez-lui l'IP locale du serveur (`192.168.1.20`). Notez le *token*.
2. Dans NPM, *SSL Certificates › Add SSL Certificate › Let's Encrypt* : domaine `monshare.duckdns.org`, cochez **Use a DNS Challenge**, fournisseur **DuckDNS**, collez le token.
3. Dans le Proxy Host de share : *Domain Names* `monshare.duckdns.org`, onglet **SSL** : ce certificat, et **Force SSL**.
4. Dans `docker-compose.yml` : `SHARE_BASE_URL: "https://monshare.duckdns.org"` et `SHARE_SECURE_COOKIES: "true"`, puis `docker compose up -d`.

Si le nom ne répond pas depuis le réseau local, la box bloque peut-être les réponses DNS vers une IP locale (protection « DNS rebinding ») : ajoutez une exception pour `duckdns.org` dans ses réglages.

</details>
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

Les migrations de la base sont appliquées automatiquement au démarrage. Avec Docker, voir la [section 3.4](#34-mettre-à-jour-sauvegarder-désinstaller-docker).

### 5.1 Mise à jour depuis l'application

Avec Docker, la page **Administration** contient un bouton **Mettre à jour** (section « Mise à jour et sauvegarde »). Il ne met pas à jour share lui-même : il écrit une demande dans le volume de données, et un petit service sur l'hôte la traite. L'application n'a jamais accès à Docker.

Ce service doit être installé une fois sur le serveur. Il se trouve dans le dossier `deploy/` du dépôt. Depuis ce dossier :

```bash
sudo install -m 755 deploy/share-update.sh /usr/local/bin/share-update.sh
sudo install -m 644 deploy/share-update.service /etc/systemd/system/share-update.service
sudo install -m 644 deploy/share-update.timer /etc/systemd/system/share-update.timer
```

Remplacez le dossier d'utilisateur dans le service par le vôtre (ici `/home/sebastien`) :

```bash
sudo sed -i 's#/home/UTILISATEUR/#/home/sebastien/#' /etc/systemd/system/share-update.service
```

Puis activez la vérification, chaque minute :

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now share-update.timer
systemctl list-timers | grep share-update
```

Pour lancer une mise à jour, appuyez sur **Mettre à jour**. Dans la minute qui suit, l'application télécharge la dernière image (`docker compose pull share`) et redémarre le conteneur (`docker compose up -d share`). Le redémarrage interrompt le service quelques secondes. Le résultat est écrit dans le fichier `update-status` du volume et affiché sur la page Administration.

En cas d'échec :

```bash
journalctl -u share-update -n 50
```

Le dossier du projet Docker est `~/my-server` par défaut. Pour un autre dossier ou un autre nom de volume, modifiez les variables `SHARE_PROJECT_DIR` et `SHARE_VOLUME` dans le service.

---

## 6. Sauvegarde

Tout est dans `/var/lib/share` (avec Docker, voir la [section 3.4](#34-mettre-à-jour-sauvegarder-désinstaller-docker)) : la base `share.db` et le dossier `uploads`. Pour une copie cohérente, arrêtez le service le temps de la copie :

```bash
sudo systemctl stop share
```

```bash
sudo tar czf ~/share-sauvegarde-$(date +%F).tar.gz -C /var/lib share
```

```bash
sudo systemctl start share
```

> La sauvegarde contient le cloud chiffré, mais **pas** la phrase de récupération du cloud : sans elle, une restauration ne permet plus de lire les fichiers du cloud si la phrase secrète est oubliée. Gardez-la à part, dans un gestionnaire de mots de passe.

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

Avec Docker, voir la [section 3.4](#34-mettre-à-jour-sauvegarder-désinstaller-docker).

---

## 8. Configuration

Variables d'environnement, dans `/etc/share/share.env` (installation source) ou `docker-compose.yml` (Docker). Redémarrez après chaque modification.

| Variable | Défaut | Rôle |
|---|---|---|
| `SHARE_BIND` | `0.0.0.0:8080` | Adresse et port d'écoute |
| `SHARE_BASE_URL` | *(IP de la machine)* | Adresse mise dans les liens de partage, par exemple `https://share.example.com`. Sans elle, l'application utilise l'IP de la machine sur le réseau local |
| `SHARE_DATA_DIR` | `./data` | Dossier de la base et des fichiers |
| `SHARE_DISKS_DIR` | *(aucun)* | Dossier où sont montés les disques externes du Cloud partagé, un sous-dossier par disque |
| `SHARE_SECURE_COOKIES` | `false` | `true` derrière HTTPS |
| `SHARE_TRUST_PROXY` | `false` | `true` derrière un reverse proxy, pour que la limite de tentatives voie l'adresse réelle des visiteurs (via `X-Forwarded-For`) |
| `SHARE_MAX_SIZE_MB` | *(aucune)* | Taille maximale d'un partage. Ne s'applique pas aux copies faites depuis le cloud (l'espace disque reste vérifié) |
| `SHARE_MIN_FREE_MB` | `512` | Espace disque toujours laissé libre : un envoi qui l'entamerait est refusé |
| `RUST_LOG` | `share=info,tower_http=info` | Niveau des journaux |

---

## 9. Sécurité

- Chiffrement de bout en bout optionnel (voir [plus haut](#chiffrement-de-bout-en-bout)) : le serveur ne voit ni le contenu ni le nom des fichiers chiffrés
- Mots de passe hachés avec argon2 ; au plus 4 calculs en parallèle pour éviter la surcharge
- Limite de tentatives :
  - connexion : 10 échecs par adresse et 20 par compte en 15 minutes
  - partage protégé : 10 échecs par adresse et 50 par partage en 15 minutes
  - les compteurs sont en mémoire et repartent à zéro au redémarrage
- Protection CSRF : jeton par session sur chaque action d'un utilisateur connecté, et refus des requêtes venant d'un autre site (en-têtes `Sec-Fetch-Site` / `Origin`)
- Cookies HttpOnly et SameSite=Lax, en-têtes CSP et anti-cadre, liens de partage jamais transmis aux autres sites
- Fichiers toujours servis en pièce jointe ; noms sur disque générés par le serveur
- Service systemd durci : utilisateur dédié, écriture limitée à `/var/lib/share`
- Cloud personnel : la clé du cloud n'existe qu'enveloppée par la phrase secrète et par la phrase de récupération ; le serveur ne garde que ces copies chiffrées et ne voit jamais de clair
- Partage avec des personnes : la clé du partage est enveloppée pour chaque destinataire (ECDH P-256 et AES-256-GCM) ; un visiteur non invité ne peut ni ouvrir la page, ni télécharger
- Un compte connecté peut vérifier qu'un identifiant de compte existe (la clé publique est accessible à tout compte connecté)

Pour une exposition sur Internet, le HTTPS ([section 4](#4-https-avec-nginx)) est indispensable.

---

## 10. Dépannage

| Problème | Solution |
|---|---|
| La page ne s'ouvre pas | `sudo systemctl status share`, puis `sudo journalctl -u share -n 50`. Vérifiez le pare-feu (`sudo ufw status`) |
| « Requête refusée : elle ne provient pas de ce site » | Le navigateur envoie une adresse différente de celle du serveur. Derrière nginx, vérifiez que `share-proxy.conf` transmet bien `Host $host` |
| « Le chiffrement n'est disponible qu'en HTTPS » | Normal sans HTTPS : suivez la [section 4](#4-https-avec-nginx) |
| « Lien incomplet : la clé de déchiffrement manque » | Le lien a été coupé avant le `#`. Renvoyez le lien complet |
| « Trop de tentatives » | Attendez 15 minutes, ou redémarrez le service : `sudo systemctl restart share` |
| Les liens copiés contiennent une mauvaise adresse | Définissez `SHARE_BASE_URL` |
| Erreur 413 lors d'un envoi derrière nginx | `client_max_body_size` est trop petit : vérifiez que `share-proxy.conf` est bien inclus |
| Port 8080 déjà utilisé | Changez le port dans `SHARE_BIND` (et dans `nginx-share.conf` si besoin) |
| « Phrase incorrecte » au déverrouillage du cloud | Vérifiez la phrase (majuscules et espaces comptent). Si elle est perdue, utilisez la phrase de récupération |
| « Le cloud doit être ouvert en HTTPS » | Le cloud demande HTTPS ou `localhost` : suivez la [section 4](#4-https-avec-nginx) |
| « … est introuvable ou n'a pas encore ouvert son cloud » | Le destinataire doit s'être connecté et avoir ouvert son cloud au moins une fois |
| « Espace disque insuffisant » lors d'une copie vers un partage | L'espace disque est vérifié même pour les copies du cloud : libérez de la place |
| Un visiteur voit « Partage réservé » | Normal : le partage est réservé aux personnes invitées, qui doivent se connecter avec leur compte |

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
- `src/drive.rs` : cloud personnel (dossiers, versions, clés, partage avec des personnes)
- `src/disk.rs` : espace disque, refus des envois trop gros
- `src/admin.rs` : gestion des utilisateurs, quotas, nettoyage des partages (sans accès à leur contenu)
- `src/views.rs` et `templates/` : pages HTML (Askama)
- `static/crypto.js` : chiffrement de bout en bout (AES-GCM, ChaCha20-Poly1305, PBKDF2, ECDH)
- `static/upload.js` et `static/download.js` : envoi chiffré, déchiffrement côté destinataire
- `static/drive.js` : interface du cloud, aperçus, partage
- `static/qrcode.js` : générateur de QR code (qrcode-generator 2.0.4, MIT), intégré au projet
- `static/` : CSS, JavaScript, logo
- `migrations/` : schéma SQLite (0001 à 0006, appliquées au démarrage)
- `deploy/` : service systemd, configuration et site nginx

---

<p align="center">
  <img src="static/logo.svg" width="36" alt=""><br>
  <sub><b>share.</b> — fait avec Rust, pour garder ses fichiers chez soi.</sub>
</p>
