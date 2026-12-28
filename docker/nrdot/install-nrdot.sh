#!/bin/bash
# NRDOTをホストOSにインストールしてMySQL DB360用設定を配置するスクリプト
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

COLLECTOR_VERSION="2.13.0"
COLLECTOR_ARCH="amd64"

echo "=== Downloading NRDOT Collector v${COLLECTOR_VERSION} ==="
curl -fsSL "https://github.com/newrelic/nrdot-collector-releases/releases/download/${COLLECTOR_VERSION}/nrdot-collector_${COLLECTOR_VERSION}_linux_${COLLECTOR_ARCH}.deb" \
  -o /tmp/nrdot-collector.deb

echo "=== Installing NRDOT Collector ==="
dpkg -i /tmp/nrdot-collector.deb
systemctl disable nrdot-collector
systemctl stop nrdot-collector || true

echo "=== Deploying config ==="
mkdir -p /etc/nrdot-collector
cp "$SCRIPT_DIR/otel-config.yml" /etc/nrdot-collector/mysql-config.yml

# .envから読み取り（user-data実行時もSSM経由で生成済みの.envを参照）
DB_USERNAME=$(grep ^DB_USERNAME "$COMPOSE_DIR/.env" | cut -d= -f2)
DB_PASSWORD=$(grep ^DB_PASSWORD "$COMPOSE_DIR/.env" | head -1 | cut -d= -f2)
NEW_RELIC_LICENSE_KEY=$(grep ^NEW_RELIC_LICENSE_KEY "$COMPOSE_DIR/.env" | cut -d= -f2)

cat > /etc/nrdot-collector/env.conf << EOF
DB_USERNAME=${DB_USERNAME}
DB_PASSWORD=${DB_PASSWORD}
NEW_RELIC_LICENSE_KEY=${NEW_RELIC_LICENSE_KEY}
EOF
chmod 600 /etc/nrdot-collector/env.conf

echo "=== Configuring systemd override ==="
mkdir -p /etc/systemd/system/nrdot-collector.service.d
cat > /etc/systemd/system/nrdot-collector.service.d/override.conf << 'EOF'
[Service]
EnvironmentFile=/etc/nrdot-collector/env.conf
ExecStart=
ExecStart=/usr/bin/nrdot-collector --config /etc/nrdot-collector/mysql-config.yml
EOF

systemctl daemon-reload
systemctl enable nrdot-collector
systemctl start nrdot-collector
sleep 5
systemctl status nrdot-collector --no-pager
echo "=== NRDOT installed and started ==="
