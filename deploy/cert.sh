# The HTTPS certificate of this server. Sourced by deploy/install.sh (only for --lan); nothing here runs by itself.
#
# Two certificates, made here, so a PC can trust this server on purpose without trusting anything else about it:
#   ca.pem / ca.key    a small certificate authority of this server (pathlen 0: it cannot make other authorities). Its KEY is readable by root only. It is made once and kept, so a
#                      PC that trusts it keeps trusting it when the server's own certificate is renewed.
#   cert.pem / key.pem the server's certificate, signed by that authority: it names this computer and each of its addresses, is for web servers only (serverAuth) and cannot sign
#                      anything (CA:FALSE). This is what VMOS presents, and what the VMOS phone app checks by fingerprint.
# (A self-signed certificate that is not an authority is not accepted as a trusted root by Chrome or Edge, and one that is an authority can sign for any website if its key leaks,
# so this is the arrangement that is both accepted and safe to trust.) The page  /trust  on the server gives people ca.pem and the steps for Windows (vmos/trust.py).
#
# Settings, for the rare case the guess is wrong (all optional):
#   VMOS_CERT_NAMES="vmos.lan 10.0.0.9"   more names and addresses to put in the certificate (an address is told from a name by its shape)
#   VMOS_CERT_IPS="10.0.0.5 10.0.0.6"     use exactly these addresses instead of the ones found on this computer
#   VMOS_CERT_HOST=name                   use this as the host name instead of  hostname -f   (tests)

# cert_words: one name or address per line, no duplicates, in the order they are likely to matter.
cert_words() {
  local fq sh ip w extra=${VMOS_CERT_NAMES-}
  fq=${VMOS_CERT_HOST:-$(hostname -f 2>/dev/null || hostname)}; sh=${fq%%.*}
  {
    echo "$fq"; echo "$sh"; echo "$sh.mshome.net"; echo "$sh.local"; echo localhost
    if [ -n "${VMOS_CERT_IPS-}" ]; then for ip in $VMOS_CERT_IPS; do echo "$ip"; done
    else
      # every address this computer has, except the private bridges of containers, machines and tunnels
      ip -4 -o addr show scope global 2>/dev/null | awk '$2 !~ /^(docker|br-|virbr|veth|vmos|wg|tap|lo$)/ {split($4, a, "/"); print a[1]}'
    fi
    echo 127.0.0.1
    for w in ${extra//,/ }; do echo "$w"; done
  } | awk 'NF && !seen[$0]++'
}

# cert_san: the same list as OpenSSL's subjectAltName text:  DNS:name,IP:address,...
cert_san() {
  local w out=""
  while read -r w; do
    if [[ "$w" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then out+="IP:$w,"; else out+="DNS:$w,"; fi
  done < <(cert_words)
  echo "${out%,}"
}

# make_cert DIR: makes DIR/ca.pem + ca.key (only when they are not there yet) and a new DIR/cert.pem + key.pem signed by it. Replaces nothing until everything is made.
make_cert() {
  local dir=$1 fq tmp
  fq=${VMOS_CERT_HOST:-$(hostname -f 2>/dev/null || hostname)}
  tmp=$(mktemp -d "$dir/.new.XXXXXX") || return 1
  if [ -f "$dir/ca.pem" ] && [ -f "$dir/ca.key" ]; then
    cp "$dir/ca.pem" "$dir/ca.key" "$tmp/"
  else
    openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=VMOS local authority (${fq})" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>/dev/null || { rm -rf "$tmp"; return 1; }
    touch "$tmp/new-ca"
  fi
  printf '%s\n' "subjectAltName=$(cert_san)" "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature,keyEncipherment" "extendedKeyUsage=serverAuth" \
      "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid" > "$tmp/leaf.ext"
  if ! { openssl req -new -newkey rsa:3072 -nodes -subj "/CN=${fq}" -keyout "$tmp/key.pem" -out "$tmp/leaf.csr" 2>/dev/null \
         && openssl x509 -req -in "$tmp/leaf.csr" -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" -set_serial "0x1$(openssl rand -hex 15)" -days 825 -sha256 -extfile "$tmp/leaf.ext" -out "$tmp/cert.pem" 2>/dev/null; }; then
    rm -rf "$tmp"; return 1
  fi
  if getent group vmos >/dev/null 2>&1; then chgrp vmos "$tmp/key.pem" "$tmp/cert.pem" "$tmp/ca.pem"; fi
  chmod 640 "$tmp/key.pem" "$tmp/cert.pem" "$tmp/ca.pem"; chmod 600 "$tmp/ca.key"       # the authority's key: root only
  if [ -f "$tmp/new-ca" ]; then mv -f "$tmp/ca.key" "$dir/ca.key" && mv -f "$tmp/ca.pem" "$dir/ca.pem"; fi
  mv -f "$tmp/key.pem" "$dir/key.pem" && mv -f "$tmp/cert.pem" "$dir/cert.pem"; rm -rf "$tmp"
}

# cert_fingerprint FILE: SHA-256 of the certificate, as the page /trust and Windows show it (AA:BB:...).
cert_fingerprint() { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2; }

# cert_is_old FILE: succeeds for a server certificate from an older installer, which can sign other certificates (CA:TRUE) and so should not be trusted on a PC.
cert_is_old() { openssl x509 -in "$1" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE'; }
