#!/bin/bash
# The update helper and the Hot Staging Zone. Sourced by install.sh, which provides: SRC ENVF MODE PORT, and the functions ok warn.
# - setup_devops:  puts the root helper (devops.py) and its two systemd units in place and tells it where the VMOS folder is. Everything the Developers page does on this
#                  computer (installing an approved change, rolling back, copying the live site into the preview) goes through that helper.
# - setup_staging: builds the preview program (from the "staging" branch on GitHub when one is waiting, otherwise a copy of the live version), makes the user, folders and
#                  settings of the Hot Staging Zone, and starts it when it has been given a copy of the live site (Developers page, "Copy the live site").
# (every place can be moved by an environment variable: the tests run this against a made-up server; on a real one nothing is set and these are the defaults)
STG_PORT=${VMOS_STAGING_PORT:-8444}; STG_DATA=${VMOS_STAGING_DATA:-/var/lib/vmos-staging}; STG_APP=${VMOS_STAGING_APP:-/opt/vmos-staging}; DEVOPS=${VMOS_DEVOPS:-/var/lib/vmos-devops}
LIBDIR=${VMOS_LIBDIR:-/usr/local/lib/vmos}; ETCDIR=${VMOS_ETCDIR:-/etc/vmos}; UNITDIR=${VMOS_UNITDIR:-/etc/systemd/system}; SYSD=${VMOS_SYSD:-/run/systemd/system}; LIVEPY=${VMOS_LIVEPY:-/opt/vmos/venv/bin/python}

setup_devops() {
  command -v git >/dev/null 2>&1 || { warn "git is not installed, so the Developers page cannot update VMOS. Later:  sudo apt-get install git openssh-client"; return 1; }
  install -d -m 0755 "$LIBDIR" "$DEVOPS" "$DEVOPS/history" "$DEVOPS/log"
  install -d -o vmos -g vmos -m 0750 "$DEVOPS/request"
  install -m 0755 -o root -g root "$SRC/deploy/devops.py" $LIBDIR/devops.py
  local err; err=$(mktemp)
  if ! (cd / && python3 $LIBDIR/devops.py install-record --src "$SRC") >/dev/null 2>"$err"; then
    warn "The Developers page needs the folder you installed from to be a git checkout ($(tr '\n' ' ' <"$err" | cut -c1-160))."; rm -f "$err"; return 1
  fi
  rm -f "$err"
  if [ -d "$SYSD" ]; then
    install -m 0644 "$SRC/deploy/vmos-devops.service" "$SRC/deploy/vmos-devops.path" "$UNITDIR"/
    systemctl daemon-reload
    systemctl enable vmos-devops.path >/dev/null 2>&1; systemctl start vmos-devops.path >/dev/null 2>&1 || true      # never restart vmos-devops.service from here: it may be the one running this installer
  fi
  ok "Update helper (applies changes you approve on the Developers page)"
}

setup_staging() {
  local out own PY=$LIVEPY
  id vmos-staging >/dev/null 2>&1 || useradd --system --home "$STG_DATA" --shell /usr/sbin/nologin vmos-staging
  getent group kvm >/dev/null && usermod -aG kvm vmos-staging || true
  install -d -o vmos-staging -g vmos-staging -m 0750 "$STG_DATA"
  if ! out=$(cd / && python3 $LIBDIR/devops.py stage-build --src "$SRC" 2>&1); then
    warn "The Hot Staging Zone could not be built ($(echo "$out" | tail -1 | cut -c1-160)). The live site is not affected."; return 1
  fi
  own=$(echo "$out" | tail -1 | python3 -c 'import sys,json; print(1 if json.load(sys.stdin).get("own_venv") else 0)' 2>/dev/null || echo 0)
  if [ "$own" = 1 ]; then
    [ -x "$STG_APP/venv/bin/python" ] || python3 -m venv "$STG_APP/venv"
    "$STG_APP/venv/bin/pip" install -q --upgrade pip && "$STG_APP/venv/bin/pip" install -q -r "$STG_APP/requirements.txt" || { warn "The preview's own Python packages could not be installed."; return 1; }
    PY="$STG_APP/venv/bin/python"
  fi
  printf '#!/bin/sh\nexec %s -m vmos serve\n' "$PY" > "$STG_APP/run.sh"; chmod 0755 "$STG_APP/run.sh"
  # its settings: the same address and strength settings as the live site, but its own port, folders and user, no machine network, no phone app
  local e=$ETCDIR/staging.env host cert=""
  host=$(grep -E '^VMOS_HOST=' "$ENVF" | tail -1 | cut -d= -f2); host=${host:-127.0.0.1}
  {
    echo "# Written by the installer: the Hot Staging Zone. It never shares a folder, port or password file with the live site."
    echo "VMOS_STAGING=1"; echo "VMOS_PORT=$STG_PORT"; echo "VMOS_HOST=$host"
    echo "VMOS_VAULT=$STG_DATA/vault"; echo "VMOS_BACKUP=$STG_DATA/backups"; echo "VMOS_CACHE=$STG_DATA/cache"; echo "VMOS_IMAGES=$STG_DATA/images"; echo "VMOS_FILTER_DIR=$STG_DATA/filter"
    echo "VMOS_RUN=/run/vmos-staging"; echo "VMOS_RAM=/dev/shm/vmos-staging"; echo "VMOS_FW_DIR=$STG_DATA/fw-in"; echo "VMOS_FW_RUN=$STG_DATA/fw-run"
    echo "VMOS_DEV=$STG_DATA/dev"; echo "VMOS_NET=none"; echo "VMOS_VULN_AUTO=0"
    grep -E '^VMOS_KDF_(T|M|P)=' "$ENVF" || true
    if grep -qE '^VMOS_TLS_CERT=.' "$ENVF" && [ -f $ETCDIR/tls/cert.pem ]; then
      install -d -m 0750 -g vmos-staging "$ETCDIR/staging-tls"
      install -m 0640 -g vmos-staging $ETCDIR/tls/cert.pem $ETCDIR/staging-tls/cert.pem; install -m 0640 -g vmos-staging $ETCDIR/tls/key.pem $ETCDIR/staging-tls/key.pem
      if [ -f $ETCDIR/tls/ca.pem ]; then install -m 0640 -g vmos-staging $ETCDIR/tls/ca.pem $ETCDIR/staging-tls/ca.pem; fi      # the authority's certificate only, for the page /trust: never its key
      echo "VMOS_TLS_CERT=$ETCDIR/staging-tls/cert.pem"; echo "VMOS_TLS_KEY=$ETCDIR/staging-tls/key.pem"
    fi
  } > "$e.new"
  chgrp vmos-staging "$e.new"; chmod 0640 "$e.new"; mv "$e.new" "$e"
  if [ -d "$SYSD" ]; then
    install -m 0644 "$SRC/deploy/vmos-staging.service" "$UNITDIR"/
    systemctl daemon-reload; systemctl enable vmos-staging >/dev/null 2>&1
    if [ -f "$STG_DATA/vault/header.json" ]; then systemctl restart vmos-staging && ok "Hot Staging Zone restarted with the preview" || warn "The Hot Staging Zone did not start. See: systemctl status vmos-staging"
    else ok "Hot Staging Zone built; open the Developers page and press \"Copy the live site\" to start it"; fi
  else
    ok "Hot Staging Zone built (systemd is not running here, so it was not started)"
  fi
  if grep -qE '^VMOS_TLS_CERT=.' "$ENVF" && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then ufw allow ${STG_PORT}/tcp >/dev/null 2>&1 && ok "Firewall (ufw): opened port ${STG_PORT} for the preview"; fi
}
