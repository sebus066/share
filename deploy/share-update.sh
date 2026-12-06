#!/bin/sh
# Mise à jour de share demandée depuis l'interface d'administration.
#
# Exécuté sur l'hôte toutes les minutes (share-update.timer). L'application
# écrit une demande dans le volume de données ; ce script la lit, relance
# l'image, puis écrit le résultat dans le même volume. L'application n'a
# jamais accès à Docker.
set -eu

PROJECT_DIR="${SHARE_PROJECT_DIR:-$HOME/my-server}"
VOLUME="${SHARE_VOLUME:-my-server_share-data}"

VOL_DIR=$(docker volume inspect -f '{{ .Mountpoint }}' "$VOLUME")
REQUEST="$VOL_DIR/update-request"
STATUS="$VOL_DIR/update-status"

[ -f "$REQUEST" ] || exit 0
rm -f "$REQUEST"
echo "$(date '+%Y-%m-%d %H:%M') : mise à jour en cours" > "$STATUS"

if cd "$PROJECT_DIR" && docker compose pull share && docker compose up -d share; then
    docker image prune -f >/dev/null 2>&1 || true
    echo "$(date '+%Y-%m-%d %H:%M') : mise à jour terminée" > "$STATUS"
else
    echo "$(date '+%Y-%m-%d %H:%M') : échec (voir journal : journalctl -u share-update)" > "$STATUS"
    exit 1
fi
