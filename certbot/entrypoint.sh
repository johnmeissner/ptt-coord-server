#!/bin/sh
# Issues and renews the server's Let's Encrypt certificate with a Cloudflare DNS-01 challenge.
# The API token comes from .env (CLOUDFLARE_API_TOKEN, Zone:DNS:Edit permission).
set -eu
: "${DOMAIN:?set DOMAIN in .env}"
: "${CLOUDFLARE_API_TOKEN:?set CLOUDFLARE_API_TOKEN in .env}"
: "${LETSENCRYPT_EMAIL:?set LETSENCRYPT_EMAIL in .env}"
umask 077
printf 'dns_cloudflare_api_token = %s\n' "$CLOUDFLARE_API_TOKEN" > /tmp/cloudflare.ini
while true; do
  certbot certonly --non-interactive --agree-tos -m "$LETSENCRYPT_EMAIL" \
    --dns-cloudflare --dns-cloudflare-credentials /tmp/cloudflare.ini \
    --dns-cloudflare-propagation-seconds 30 \
    --keep-until-expiring -d "$DOMAIN" || echo "certbot failed; retrying later"
  # Readable by the server container (runs as uid 65532 "nonroot").
  chmod -R go+rX /etc/letsencrypt/live /etc/letsencrypt/archive 2>/dev/null || true
  sleep 43200
done
