#!/usr/bin/env bash
#
# Install / update the IAM Identity Center tool (Flask) on Amazon Linux 2023.
# Run from the iam-sso/ directory of the cloned repo, via SSM or a session.
# Idempotent. Runs on 127.0.0.1:8090 behind nginx at /iam-sso/.
#
set -euo pipefail

APP_DIR=/opt/cloud-infra-automation/iam-sso
SVC=iam-sso
SVC_USER=iamsso

echo "== 1. Service user + group =="
if ! getent group "$SVC_USER" >/dev/null; then
  sudo groupadd --system "$SVC_USER"
fi
if ! id "$SVC_USER" >/dev/null 2>&1; then
  sudo useradd --system --no-create-home --shell /sbin/nologin -g "$SVC_USER" "$SVC_USER"
else
  sudo usermod -g "$SVC_USER" "$SVC_USER"
fi

echo "== 2. App directory =="
sudo mkdir -p "$APP_DIR"

echo "== 3. Copy application files =="
SAME_DIR=false
[ "$(pwd -P)" = "$(readlink -f "$APP_DIR")" ] && SAME_DIR=true
for f in app.py requirements.txt static/index.html; do
  if [ ! -f "./$f" ]; then
    echo "ERROR: missing $f in $(pwd). Run from the iam-sso/ dir." >&2
    exit 1
  fi
done
if $SAME_DIR; then
  echo "Running from $APP_DIR itself; files already in place."
else
  sudo cp ./app.py ./requirements.txt "$APP_DIR/"
  sudo mkdir -p "$APP_DIR/static"
  sudo cp ./static/index.html "$APP_DIR/static/index.html"
fi

echo "== 4. Python venv + deps =="
if [ ! -d "$APP_DIR/venv" ]; then
  sudo python3 -m venv "$APP_DIR/venv"
fi
sudo "$APP_DIR/venv/bin/pip" install --upgrade pip
sudo "$APP_DIR/venv/bin/pip" install -r "$APP_DIR/requirements.txt"

echo "== 5. Permissions =="
sudo chown -R "$SVC_USER":"$SVC_USER" "$APP_DIR"

echo "== 6. systemd unit =="
# Do not clobber an existing unit (it may hold a filled-in SSO_ADMIN_ROLE_ARN).
if [ -f /etc/systemd/system/${SVC}.service ]; then
  echo "Existing ${SVC}.service is configured; leaving it in place."
else
  sudo cp ./deploy/iam-sso.service /etc/systemd/system/${SVC}.service
  echo "NOTE: edit /etc/systemd/system/${SVC}.service (SSO_ADMIN_ROLE_ARN) before use."
fi
sudo systemctl daemon-reload
sudo systemctl enable "$SVC"
sudo systemctl restart "$SVC"

echo "== 7. Status =="
sleep 2
sudo systemctl --no-pager status "$SVC" || true
echo
curl -fsS http://127.0.0.1:8090/ >/dev/null && echo "8090 responding" || echo "8090 not responding yet"
echo "Done. '$SVC' on 127.0.0.1:8090, fronted by nginx at /iam-sso/."
