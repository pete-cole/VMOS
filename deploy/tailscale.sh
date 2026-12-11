# Sourced by install.sh (not run on its own). Gets this server ready for the phone app: Tailscale installed, running, and allowed to be controlled by VMOS.
# Needs the caller's ok() and warn() functions, and to run as root. It never signs in to Tailscale: that is done on VMOS's APP page, on Tailscale's own sign-in page.
# Anything that goes wrong is a warning with the exact command to run later, never a stop: VMOS works without Tailscale, only the phone app needs it.
TS_USER="${TS_USER:-vmos}"                                   # the account VMOS runs as
TS_SOCK="${TS_SOCK:-/run/tailscale/tailscaled.sock}"
TS_SCRIPT_URL="${TS_SCRIPT_URL:-https://tailscale.com/install.sh}"

setup_tailscale() {
  local script log i
  if command -v tailscale >/dev/null 2>&1; then
    ok "Tailscale is already installed ($(tailscale version 2>/dev/null | head -1))"
  else
    script=$(mktemp); log=$(mktemp)
    if curl -fsSL --max-time 60 -o "$script" "$TS_SCRIPT_URL" && [ "$(head -c 2 "$script")" = "#!" ] && [ "$(wc -c < "$script")" -gt 1000 ]; then
      # Tailscale's own installer: it adds Tailscale's signed package repository for this version of Ubuntu or Debian and installs the package.
      if sh "$script" >"$log" 2>&1 && command -v tailscale >/dev/null 2>&1; then
        ok "Tailscale installed ($(tailscale version 2>/dev/null | head -1))"
      else
        warn "Tailscale did not install. The last lines said:"; tail -n 5 "$log" | sed 's/^/        /'
        warn "Later:  curl -fsSL https://tailscale.com/install.sh | sh   then run this installer again."
      fi
    else
      warn "Could not download Tailscale's installer from tailscale.com (is this computer online?). Later:  curl -fsSL https://tailscale.com/install.sh | sh   then run this installer again."
    fi
    rm -f "$script" "$log"
  fi
  command -v tailscale >/dev/null 2>&1 || { warn "The phone app will not work until Tailscale is installed."; return 0; }

  if [ -d /run/systemd/system ]; then systemctl enable --now tailscaled >/dev/null 2>&1 || warn "Could not start the Tailscale service. Check: systemctl status tailscaled"; fi
  for i in $(seq 1 20); do [ -S "$TS_SOCK" ] && break; sleep 1; done
  if [ ! -S "$TS_SOCK" ]; then warn "The Tailscale service is not answering yet. Run this installer again in a minute."; return 0; fi

  # VMOS runs without special rights, so Tailscale is told once that this account may control it (sign it in, sign it out, read who is on the network).
  if tailscale set --operator="$TS_USER" >/dev/null 2>&1; then ok "Tailscale lets VMOS control it (operator: $TS_USER)"
  else warn "Could not give VMOS control of Tailscale. Later:  sudo tailscale set --operator=$TS_USER"; fi
}
