#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${1:-_}"
APP_DIR="/opt/proyecto_pyc"

sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg nginx certbot python3-certbot-nginx

if ! command -v docker >/dev/null 2>&1; then
    curl -fsSL https://get.docker.com | sudo sh
    sudo usermod -aG docker "$USER" || true
fi

sudo mkdir -p "$APP_DIR/uploads"
cd "$APP_DIR"

sudo docker compose up -d --build

sed "s/__DOMAIN__/${DOMAIN}/g" deploy/nginx.host.conf | sudo tee /etc/nginx/sites-available/pyc >/dev/null
sudo ln -sf /etc/nginx/sites-available/pyc /etc/nginx/sites-enabled/pyc
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t
sudo systemctl restart nginx

echo "Docker stack and host Nginx are active."
echo "Enable HTTPS by running:"
echo "sudo certbot --nginx -d ${DOMAIN}"
