#!/bin/bash
# VMOS health check for macOS.
#
# Run it once as an administrator:   sudo bash vmos-health.sh
# It reports the macOS version, which security updates are waiting and whether the firewall is on, to your VMOS server, every 15 minutes (every two minutes while the server is
# waiting for something to be fixed). When VMOS asks, it can do only these things: install the waiting security updates, switch the firewall on, and restart if the updates need it.
# It talks only to the VMOS server named below, over a connection that is checked against the server's own certificate.
# Remove it with:  sudo bash "/usr/local/lib/vmos-agent/agent.sh" uninstall
VERSION=@@VERSION@@
URL='@@URL@@'
PIN_SPKI='@@PIN_SPKI@@'       # the server certificate's public-key pin for curl (sha256//...); empty only when the server has no certificate (then the connection is not protected)
CODE='@@CODE@@'               # the one-time code; the installed copy has none
CONF_DIR="${VMOS_AGENT_CONF:-/Library/Application Support/VMOS}"
LIB_DIR="${VMOS_AGENT_DIR:-/usr/local/lib/vmos-agent}"
CONF="$CONF_DIR/agent.conf"
FW=/usr/libexec/ApplicationFirewall/socketfilterfw
export LC_ALL=C

say() { printf '%s\n' "$*"; }
jstr() { printf '%s' "$1" | LC_ALL=C tr -d '\000-\037' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }

post() {   # post URL PATH JSON [TOKEN] : prints the answer; returns 1 if the server said no
  local pin=() auth=() out code
  [ -n "$PIN_SPKI_NOW" ] && pin=(--pinnedpubkey "$PIN_SPKI_NOW" -k)
  [ -n "${4:-}" ] && auth=(-H "Authorization: Bearer $4")
  out=$(printf '%s' "$3" | /usr/bin/curl -sS --max-time 120 "${pin[@]}" "${auth[@]}" -H 'X-VMOS: 1' -H 'Content-Type: application/json' --data-binary @- -w '\n%{http_code}' "$1$2" 2>&1) || { say "$out"; return 1; }
  code=$(printf '%s' "$out" | tail -n1); out=$(printf '%s' "$out" | sed '$d')
  [ "$code" -lt 400 ] 2>/dev/null || { say "The server said $code: $out"; return 1; }
  printf '%s' "$out"
}

jfield() { REPLY_JSON="$1" /usr/bin/osascript -l JavaScript -e 'var r=JSON.parse($.NSProcessInfo.processInfo.environment.objectForKey("REPLY_JSON").js); '"$2" 2>/dev/null; }

# ---- what is installed -----------------------------------------------------------------------------------------------------------
pending_json() {
  local out items="" first=1 title sev line
  out=$(/usr/sbin/softwareupdate -l 2>&1) || { printf '[]'; PENDING_KNOWN=false; return; }
  PENDING_KNOWN=true
  while IFS= read -r line; do
    case "$line" in
      *"Title: "*)
        title=${line#*Title: }; title=${title%%,*}
        sev=""; case "$line" in *"Recommended: YES"*) sev="Important";; esac
        case "$title" in *ecurity*|*Safari*|macOS*) sev="Important";; esac
        [ $first -eq 1 ] || items="$items,"; first=0
        items="$items{\"kb\":\"\",\"title\":\"$(jstr "$title")\",\"cves\":[],\"sev\":\"$sev\",\"reboot\":false,\"size\":0}";;
    esac
  done <<< "$out"
  printf '[%s]' "$items"
}

report_json() {
  local name ver build pend rb=false
  name=$(/usr/bin/sw_vers -productName); ver=$(/usr/bin/sw_vers -productVersion); build=$(/usr/bin/sw_vers -buildVersion)
  pend=$(pending_json)
  printf '{"os":{"family":"mac","id":"macos","name":"%s %s","version":"%s","build":0,"arch":"%s","kernel":"%s"},"items":[],"hotfixes":[],"pending":%s,"pending_known":%s,"reboot_required":%s,"reboot_reasons":[]}' \
    "$(jstr "$name")" "$(jstr "$ver")" "$(jstr "$ver")" "$(uname -m)" "$(jstr "$build")" "$pend" "$PENDING_KNOWN" "$rb"
}

health_json() {
  local fw=null
  case "$($FW --getglobalstate 2>/dev/null)" in *"enabled"*|*"State = 1"*|*"State = 2"*) fw=true;; *"disabled"*|*"State = 0"*) fw=false;; esac
  printf '{"av":{"present":true,"realtime":true,"name":"XProtect","threats":0},"fw":{"enabled":%s}}' "$fw"
}

# ---- what it may be asked to do --------------------------------------------------------------------------------------------------
do_word() {   # prints ok|failed and a short message
  local out
  case "$1" in
    enable-av|update-av|scan-av) echo "ok Not used on a Mac.";;
    enable-fw) if out=$($FW --setglobalstate on 2>&1); then echo "ok The firewall is on."; else echo "failed $(printf '%s' "$out" | tail -c 150 | tr '\n' ' ')"; fi;;
    install-updates) if out=$(/usr/sbin/softwareupdate -i -a 2>&1); then echo "ok Installed."; case "$out" in *"restart"*) : > "$CONF_DIR/.restart-needed";; esac; else echo "failed $(printf '%s' "$out" | tail -c 150 | tr '\n' ' ')"; fi;;
    restart) if [ -e "$CONF_DIR/.restart-needed" ]; then rm -f "$CONF_DIR/.restart-needed"; /sbin/shutdown -r +1 "VMOS: restarting to finish security updates" >/dev/null 2>&1; echo "ok Restarting in a minute."; else echo "ok No restart is needed."; fi;;
    *) echo "failed Not something this program does.";;
  esac
}

# ---- install, run, remove -------------------------------------------------------------------------------------------------------
do_install() {
  [ "$(id -u)" -eq 0 ] || [ -n "${VMOS_AGENT_NOSERVICE:-}" ] || { say "Run this as an administrator:  sudo bash $0"; exit 1; }
  case "$CODE" in ""|*@@*) say "This copy has no one-time code. Ask the administrator for a new command."; exit 1;; esac
  PIN_SPKI_NOW=$PIN_SPKI
  local r id secret name
  r=$(post "$URL" /agent/enrol "{\"code\":\"$CODE\",\"host\":\"$(jstr "$(hostname -s)")\",\"v\":$VERSION}") || exit 1
  id=$(jfield "$r" 'r.id'); secret=$(jfield "$r" 'r.secret'); name=$(jfield "$r" 'r.name')
  [ -n "$id" ] && [ -n "$secret" ] || { say "The server's answer was not understood."; exit 1; }
  mkdir -p "$CONF_DIR" "$LIB_DIR"; chmod 700 "$CONF_DIR"
  ( umask 077; printf 'URL=%q\nPIN=%q\nTOKEN=%q\nNAME=%q\n' "$URL" "$PIN_SPKI" "$id.$secret" "$name" > "$CONF" )
  sed "s/^CODE='[^']*'/CODE=''/" "$0" > "$LIB_DIR/agent.sh"; chmod 755 "$LIB_DIR/agent.sh"
  say "Enrolled as '$name'."
  if [ -z "${VMOS_AGENT_NOSERVICE:-}" ]; then
    cat > /Library/LaunchDaemons/com.vmos.health.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.vmos.health</string>
<key>ProgramArguments</key><array><string>/bin/bash</string><string>$LIB_DIR/agent.sh</string><string>run</string></array>
<key>StartInterval</key><integer>900</integer><key>RunAtLoad</key><true/>
</dict></plist>
EOF
    chown root:wheel /Library/LaunchDaemons/com.vmos.health.plist; chmod 644 /Library/LaunchDaemons/com.vmos.health.plist
    /bin/launchctl bootout system /Library/LaunchDaemons/com.vmos.health.plist >/dev/null 2>&1 || true
    /bin/launchctl bootstrap system /Library/LaunchDaemons/com.vmos.health.plist && say "It will check in by itself, every 15 minutes and at start-up."
  fi
  do_run
}

do_run() {
  [ -r "$CONF" ] || { say "Not installed."; exit 1; }
  # shellcheck disable=SC1090
  . "$CONF"; URL_NOW=$URL; PIN_SPKI_NOW=$PIN
  local results="" report="" round reply msg next line id word res body
  for round in 1 2 3 4 5 6 7 8 9 10 11 12; do
    [ -n "$report" ] && [ -z "$results" ] || report=$(report_json)
    body="{\"agent\":{\"v\":$VERSION,\"host\":\"$(jstr "$(hostname -s)")\"},\"report\":$report,\"health\":$(health_json),\"results\":[${results}]}"
    reply=$(post "$URL_NOW" /agent/checkin "$body" "$TOKEN") || { say "Could not check in: $reply"; printf 'Could not check in: %s\n' "$reply" > "$CONF_DIR/status.txt"; exit 2; }
    results=""
    msg=$(jfield "$reply" 'r.message'); next=$(jfield "$reply" 'r.next_in')
    say "$msg"; printf '%s\n' "$msg" > "$CONF_DIR/status.txt"
    while IFS=' ' read -r id word; do
      [ -n "$id" ] && [ -n "$word" ] || continue
      res=$(do_word "$word")
      results="${results:+$results,}{\"id\":\"$(jstr "$id")\",\"ok\":$([ "${res%% *}" = ok ] && echo true || echo false),\"msg\":\"$(jstr "${res#* }")\"}"
      say "  $word: ${res%% *} ${res#* }"
    done < <(jfield "$reply" '(r.directives||[]).map(function(d){return d.id+" "+d["do"]}).join("\n")')
    if [ -z "$results" ]; then [ "${next:-3600}" -gt 300 ] && return 0; sleep 120; fi
  done
}

do_uninstall() {
  /bin/launchctl bootout system /Library/LaunchDaemons/com.vmos.health.plist >/dev/null 2>&1 || true
  rm -f /Library/LaunchDaemons/com.vmos.health.plist; rm -rf "$LIB_DIR" "$CONF_DIR"
  say "Removed. Tell the administrator, so that the computer is taken off the list in VMOS."
}

mode=${1:-}
[ -n "$mode" ] || { [ -r "$CONF" ] && mode=run || mode=install; }
case "$mode" in install) do_install;; run) do_run;; uninstall) do_uninstall;; *) say "Use: install, run or uninstall"; exit 64;; esac
