# share

Application auto-hébergée de partage de fichiers, écrite en Rust (Axum + SQLite).

## Fonctions

- Envoi de fichiers volumineux, découpés en morceaux de 8 Mo, avec reprise automatique en cas de coupure
- Lien de partage aléatoire, avec en option :
  - une date d'expiration (1 heure, 1 jour, 7 jours, 30 jours ou jamais)
  - un mot de passe
  - un nombre maximal de téléchargements (tous fichiers confondus)
  - un nom et une description
- Tableau de bord : liste des partages, copie du lien, suppression
- Comptes : le premier compte créé est administrateur, et l'administrateur crée les autres comptes
- Nettoyage automatique toutes les 10 minutes : partages expirés ou épuisés, envois abandonnés depuis plus de 24 h
- Un seul exécutable : les pages, le CSS et le JS sont intégrés

## Lancer en développement

```bash
cargo run
```

L'adresse à ouvrir (l'IP de la machine sur le réseau local, par exemple http://192.168.1.20:8080) s'affiche au démarrage. À la première visite, l'application demande de créer le compte administrateur.

## Docker

```bash
docker compose up -d --build
```

Les données (base SQLite et fichiers) sont stockées dans `./data`.

## Configuration (variables d'environnement)

| Variable | Défaut | Rôle |
|---|---|---|
| `SHARE_BIND` | `0.0.0.0:8080` | Adresse d'écoute |
| `SHARE_BASE_URL` | *(adresse réseau de la machine)* | Adresse mise dans les liens de partage, par exemple `https://share.mondomaine.fr`. Sans elle, l'application utilise l'adresse IP réelle de la machine sur le réseau local |
| `SHARE_DATA_DIR` | `./data` | Dossier de la base et des fichiers |
| `SHARE_SECURE_COOKIES` | `false` | À mettre à `true` derrière HTTPS |
| `SHARE_TRUST_PROXY` | `false` | À mettre à `true` derrière un reverse proxy, pour que la limite de tentatives voie l'adresse réelle des visiteurs (via `X-Forwarded-For`) |
| `SHARE_MAX_SIZE_MB` | *(aucune)* | Taille maximale d'un partage |
| `RUST_LOG` | `share=info,tower_http=info` | Niveau des journaux |

En production, placez l'application derrière un reverse proxy HTTPS (Caddy, Nginx, Traefik). Pensez à autoriser les requêtes d'au moins 8 Mo, la taille d'un morceau d'envoi (`client_max_body_size 16m;` pour Nginx).

## Sécurité

- Mots de passe hachés avec argon2 ; au plus 4 calculs en parallèle pour éviter la surcharge
- Limite de tentatives :
  - connexion : 10 échecs par adresse et 20 par compte en 15 minutes
  - partage protégé : 10 échecs par adresse et 50 par partage en 15 minutes
  - les compteurs sont en mémoire et repartent à zéro au redémarrage
- Protection CSRF : jeton par session sur chaque action d'un utilisateur connecté (formulaires et API d'envoi), et refus des requêtes venant d'un autre site, y compris d'une autre application sur la même machine (en-têtes `Sec-Fetch-Site` / `Origin`)
- Cookies HttpOnly et SameSite=Lax, en-têtes CSP, `no-referrer` et anti-cadre
- Fichiers toujours servis en pièce jointe, noms sur disque générés par le serveur

Pour une exposition sur Internet : HTTPS obligatoire (reverse proxy), avec `SHARE_SECURE_COOKIES=true` et `SHARE_TRUST_PROXY=true`.

## Structure

- `src/main.rs` : configuration, routes, en-têtes de sécurité
- `src/auth.rs` : installation, connexion, sessions, jetons CSRF
- `src/ratelimit.rs` : limite de tentatives
- `src/shares.rs` : partages, envoi par morceaux, téléchargement, nettoyage
- `src/admin.rs` : gestion des utilisateurs
- `src/views.rs` et `templates/` : pages HTML (Askama)
- `static/` : CSS et JavaScript
- `migrations/` : schéma SQLite
