#!/bin/bash
# ./run.sh [openssl] [ring|ready]    Every client of TLS that this machine has talks to ../judge: curl, OpenSSL, GnuTLS, NSS, which is the TLS of Firefox, Go,
# Node, Java, Python, and the one of Odin's own core. None of them has to be there. With `openssl` that library is behind the server, and otherwise
# our own TLS. Each line says what somebody wanted and what he got, and whether that is right. It needs Odin as `odin`, or in ODIN.
cd "$(dirname "$0")"; ODIN=${ODIN:-odin}; port=${PORT:-28443}; start=$SECONDS; side=; [[ " $* " = *" openssl "* ]] && side=openssl
work=$(mktemp -d); trap 'kill $server 2>/dev/null; wait $server 2>/dev/null; rm -rf "$work"' EXIT
$ODIN build ../judge -o:speed -out:"$work/judge" || exit 1
"$work/judge" $((port - 1)) threads 4 idle 3 tls "$work" "$@" 2> "$work/log" & server=$!
for i in $(seq 100); do curl -s -o "$work/up" "http://127.0.0.1:$((port - 1))/now/1" && break; sleep 0.1; done
[ -s "$work/up" ] || { cat "$work/log"; echo "the server does not begin"; exit 1; }

# says <who and what> <what has to come> <what came>
says() { if [[ $3 =~ $2 ]]; then printf 'ok      %-46s %s\n' "$1" "$3"; else printf 'WRONG   %-46s %s   and not %s\n' "$1" "$3" "$2"; fi; }
limit() { local n=$1; shift; perl -e 'alarm shift; exec @ARGV' "$n" "$@"; }
OLD='alert number 70'; [ "$side" = openssl ] && OLD='now 7'       # ours speaks TLS 1.3 and nothing older

with_curl() {
  local C="curl -sS --cacert $work/both.pem --resolve c.test:$port:127.0.0.1"
  says "curl"                     '^now 7$'       "$($C https://localhost:$port/now/7 2>&1)"
  says "curl, the other name"     '^now 8$'       "$($C https://c.test:$port/now/8 2>&1)"
  says "curl, three on one connection" '^now 1now 2 1000000 1$' "$($C https://localhost:$port/now/1 https://localhost:$port/now/2 2>&1) $($C -o /dev/null -w '%{size_download} %{num_connects}' https://localhost:$port/big/1000000/3 2>&1)"
  says "curl, a body"             '^30000$'       "$(head -c 30000 /dev/zero | tr '\0' x | $C --data-binary @- https://localhost:$port/echo 2>&1 | wc -c | tr -d ' ')"
  says "curl, HTTP and not HTTPS" 'only https'    "$(curl -sS http://localhost:$port/now/7 2>&1)"
  says "curl, HTTPS and not HTTP" 'curl: \(35\)'  "$($C https://localhost:$((port - 1))/now/7 2>&1 | head -1)"
}

R='GET /now/7 HTTP/1.1\r\nhost: a\r\n\r\n'
# talk <file> <what is said before the request> <program>...: asks, and stays on the line until the answer is in the file, or the reason why there is none.
talk() { local f=$1 before=$2 i; shift 2; : > "$f"
  (for i in $before; do sleep 0.2; echo "$i"; done; [ -n "$before" ] && sleep 0.2; printf "$R"
   for i in $(seq 120); do grep -aqE '^now 7|alert|rror' "$f" && break; sleep 0.05; done; sleep 0.1) | limit 8 "$@" > "$f" 2>&1; }
with_openssl() {
  local O
  for O in ${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl /opt/homebrew/opt/openssl@4/bin/openssl openssl}; do
    command -v "$O" > "$work/which" && "$O" version | grep -q '^OpenSSL' || continue
    local v f; v="$("$O" version | cut -d' ' -f1,2)"; f="$work/said.openssl"
    # `sort` puts "now" before "Reused" or behind it, as the language of the machine wants, so it gets none.
    ask() { local name=$1 want=$2; shift 2
      talk "$f" "" "$O" s_client -connect "localhost:$port" -CAfile "$work/both.pem" -verify_return_error "$@"
      says "$v, $name" "$want" "$(grep -aE '^(New|Reused), |^now 7|alert|ALPN protocol|Peer signature type' "$f" | sed 's/.*\(alert number [0-9]*\).*/\1/; s/, Cipher is/,/' | LC_ALL=C sort -u | tr '\n' ' ')"; }
    ask "as it is" '^ALPN protocol: http/1.1 New, TLSv1.3, .*now 7' -alpn h2,http/1.1
    ask "AES-128"  'TLS_AES_128_GCM_SHA256 .*now 7' -ciphersuites TLS_AES_128_GCM_SHA256
    ask "AES-256"  'TLS_AES_256_GCM_SHA384 .*now 7' -ciphersuites TLS_AES_256_GCM_SHA384
    ask "ChaCha20" 'TLS_CHACHA20_POLY1305_SHA256 .*now 7' -ciphersuites TLS_CHACHA20_POLY1305_SHA256
    ask "P-256"    'TLSv1.3.*now 7' -groups P-256
    ask "asked again, for P-256" 'TLSv1.3.*now 7' -groups X448:P-256
    ask "asked again, with AES-256" 'TLS_AES_256.*now 7' -groups X448:P-256 -ciphersuites TLS_AES_256_GCM_SHA384
    "$O" list -kem-algorithms 2>/dev/null | grep -q X25519MLKEM768 && ask "X25519 and ML-KEM together" 'TLSv1.3.*now 7' -groups X25519MLKEM768 && ask "a hello in small records" 'TLSv1.3.*now 7' -groups X25519MLKEM768 -max_send_frag 512
    ask "no protocol in common"  'alert number 120' -alpn h3
    ask "TLS 1.2 only"           "$OLD" -tls1_2
    ask "without old boxes on the way" 'TLSv1.3.*now 7' -no_middlebox
    ask "another name, with RSA" '^New, TLSv1.3.*(RSA-PSS|rsa_pss).*now 7' -servername c.test -verify_hostname c.test
    again() { local name=$1; shift
      talk "$f" "" "$O" s_client -connect "localhost:$port" -CAfile "$work/both.pem" -sess_out "$work/ticket" "$@"
      ask "$name" '^Reused, TLSv1.3.*now 7' -sess_in "$work/ticket" "$@"; }
    again "with a ticket"; again "with a ticket and AES-256" -ciphersuites TLS_AES_256_GCM_SHA384; again "with a ticket, asked again" -groups X448:P-256
    # K sends new keys and wants ours, and k only sends.
    talk "$f" "K k" "$O" s_client -connect "localhost:$port" -CAfile "$work/both.pem"
    says "$v, new keys, twice" 'KEYUPDATE.*KEYUPDATE.*now 7' "$(grep -aE 'KEYUPDATE|^now 7|alert' "$f" | tr '\n' ' ')"
  done
}

with_gnutls() {
  command -v gnutls-cli > "$work/g" || return 0
  local g; for g in X25519 SECP256R1; do
    says "GnuTLS, $g, with a ticket" 'resumed.*now 7' "$(printf "$R" | limit 8 gnutls-cli -p $port localhost --x509cafile "$work/both.pem" --priority "NORMAL:-GROUP-ALL:+GROUP-$g" --resume 2>&1 | grep -aE '^now 7|rror|This is a resumed' | tr '\n' ' ')"
  done
}

with_nss() {
  local N=${NSS:-/opt/homebrew/opt/nss/bin}; [ -x "$N/tstclnt" ] || return 0
  mkdir "$work/db"; "$N/certutil" -N -d "sql:$work/db" --empty-password
  local g name; for g in x25519 P256 x25519mlkem768; do for name in localhost c.test; do
    talk "$work/said.nss" "" "$N/tstclnt" -4 -h localhost -a $name -p $port -d "sql:$work/db" -V tls1.3:tls1.3 -o -I $g
    says "NSS, $g, $name" 'now 7' "$(grep -aE '^now 7|rror' "$work/said.nss" | tr '\n' ' ')"
  done; done
}

# Go wants ML-KEM and nothing else in one of its questions, and an OpenSSL before 3.5 does not know that. The one behind the server is that of this program.
behind=/opt/homebrew/opt/openssl@3/bin/openssl; [ -x $behind ] || behind=openssl
no_mlkem=; [ "$side" = openssl ] && ! "$behind" list -kem-algorithms 2>/dev/null | grep -q X25519MLKEM768 && no_mlkem=no
absent()      { ! command -v "$1" > "$work/where.$1"; }
with_go()     { absent go || (cd go && GODEBUG=tlsmlkem=1 limit 100 go run . "$work" $port "$no_mlkem" 2>&1); }
with_node()   { absent node || limit 30 node node.js "$work" $port 2>&1; }
with_java()   { absent java || ! java -version 2> "$work/java" || limit 60 java Client.java "$work" $port 2>&1; }
with_python() { absent python3 || limit 30 python3 client.py "$work" $port "$side" 2>&1; }
with_odin()   { $ODIN build odin -o:speed -out:"$work/client" 2>&1 && limit 30 "$work/client" $port "$work/both.pem" localhost c.test 2>&1; }

# Whoever is there has to finish. One that hangs, breaks off in the middle or does not compile does not say by itself that something is wrong.
all="curl openssl gnutls nss node java python odin go"; missing=
for x in $all; do { "with_$x" || echo "WRONG   $x broke off, and ended with $?"; } > "$work/$x.txt" & done
for job in $(jobs -p); do [ "$job" = $server ] || wait "$job"; done
for x in $all; do cat "$work/$x.txt"; [ -s "$work/$x.txt" ] || missing="$missing $x"; done > "$work/all"; cat "$work/all"
kill $server; wait $server; ended=$?
right=$(grep -ac '^ok ' "$work/all"); wrong=$(grep -avc '^ok ' "$work/all")
[ -s "$work/log" ] && cat "$work/log"
echo "$right are right and $wrong are wrong, with ${side:-our own TLS}, after $((SECONDS - start)) s. The server ended with $ended${missing:+. Not on this machine:$missing}"
[ "$right" -gt 0 ] && [ "$wrong" = 0 ] && [ $ended = 0 ]
