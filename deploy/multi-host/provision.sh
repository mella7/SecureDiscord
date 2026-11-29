#!/usr/bin/env bash
# Vagrant provisioner: install Docker, firewall the service ports, start this machine's part of the stack.
#   usage: provision.sh directory|broker|app
set -euo pipefail

ROLE="$1"
DIRECTORY=192.168.56.10
BROKER=192.168.56.11
APP=192.168.56.12

if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
  usermod -aG docker vagrant
fi

# Published container ports skip the INPUT chain, so the filter has to go in DOCKER-USER.
# Only the app machine may reach LDAP and AMQP on the private network.
allow_only_app() {
  local port="$1" iface
  iface=$(ip -o -4 addr show | awk '/ 192\.168\.56\./ {print $2; exit}')
  local rule=(-i "$iface" -p tcp -m conntrack --ctorigdstport "$port" --ctdir ORIGINAL ! --ctorigsrc "$APP" -j DROP)
  iptables -C DOCKER-USER "${rule[@]}" 2>/dev/null || iptables -I DOCKER-USER "${rule[@]}"
}

cd /vagrant
if [[ ! -f .env ]]; then
  echo "No .env found. On the host run: python3 scripts/bootstrap.py --public-host $APP" >&2
  exit 1
fi

export SD_DIRECTORY_HOST="$DIRECTORY" SD_BROKER_HOST="$BROKER"

case "$ROLE" in
  directory) allow_only_app 389 ;;
  broker) allow_only_app 5672 ;;
  app) ;;
  *) echo "unknown role $ROLE" >&2; exit 1 ;;
esac

docker compose --env-file .env -f "deploy/multi-host/$ROLE.yml" up -d --build
echo "sd-$ROLE is up"
