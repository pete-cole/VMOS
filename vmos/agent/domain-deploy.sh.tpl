#!/bin/sh
# Yado One health check - install or repair on one computer, with no one-time code.
#
# Run it as root on the computer:   sudo sh ./@@FILE@@
# To repair an install that is there but not working:   sudo sh ./@@FILE@@ force
#
# It enrols this computer with the domain secret (so the same file works on every computer and every time), fetches the
# check-in program from the Yado One server over a connection checked against the server's own certificate, and sets it up.
# It does nothing on a computer that already has the program, unless you pass "force". The server is reached on its address
# on the local network, where its certificate matches.
set -eu
URL='@@URL@@'
PIN_SHA='@@PIN_SHA256@@'
PIN_SPKI='@@PIN_SPKI@@'
DOMAIN='@@DOMAIN@@'
KIND='@@KIND@@'

if [ "$KIND" = mac ]; then
  CONF="/Library/Application Support/VMOS/agent.conf"; LIB="/usr/local/lib/vmos-agent/agent.sh"; RUN="/bin/bash"
else
  CONF="/etc/vmos-agent/agent.json"; LIB="/usr/local/lib/vmos-agent/agent.py"; RUN="/usr/bin/python3"
fi

if [ "$(id -u)" != 0 ]; then echo "Run this as root (with sudo)."; exit 1; fi

force=""
if [ "${1:-}" = force ] || [ "${1:-}" = repair ]; then force=1; fi
# Already set up and healthy? Then do nothing, so the same file is safe to run on every computer and to run again.
if [ -z "$force" ] && [ -f "$CONF" ] && [ -f "$LIB" ]; then
  echo "The Yado One health check is already installed here. Nothing to do (run with 'force' to repair)."
  exit 0
fi
if [ -f "$CONF" ] || [ -f "$LIB" ]; then echo "Repairing the Yado One health check on this computer..."; fi

pin=""
[ -n "$PIN_SPKI" ] && pin="--pinnedpubkey $PIN_SPKI -k"
host=$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo computer)
body="{\"domain\":\"$DOMAIN\",\"host\":\"$host\",\"kind\":\"$KIND\"}"
# exchange the domain secret for a one-time code for THIS computer (by its own address)
resp=$(printf '%s' "$body" | /usr/bin/curl -sS --max-time 120 $pin -H 'Content-Type: application/json' --data-binary @- "$URL/agent/domain") || { echo "Could not reach the Yado One server at $URL. Is this computer on the same local network?"; exit 1; }
code=$(printf '%s' "$resp" | sed -n 's/.*"code"[ ]*:[ ]*"\([^"]*\)".*/\1/p')
[ -n "$code" ] || { echo "The server did not give a code. Is \"Deploy to many\" (domain enrolment) turned on? The server said: $resp"; exit 1; }
tmp=$(mktemp "${TMPDIR:-/tmp}/vmos-health.XXXXXX")
trap 'rm -f "$tmp"' EXIT
/usr/bin/curl -sS --max-time 120 $pin -o "$tmp" "$URL/agent/script/$KIND/$code" || { echo "Could not download the program from the server."; exit 1; }
"$RUN" "$tmp"
