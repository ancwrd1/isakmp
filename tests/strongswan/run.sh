#!/bin/sh
# Runs tests/strongswan.rs against strongSwan in a container. Needs openssl, and docker or podman; with a
# rootless podman the tests run in its network namespace, as the host has no route to the containers.
set -eu

cd "$(dirname "$0")/../.."
here=tests/strongswan
name=isakmp-strongswan-$$

engine=${ENGINE:-$(command -v podman || command -v docker)}

if "$engine" --version | grep -qi podman && [ "$(id -u)" != 0 ]; then
    in_network="$engine unshare --rootless-netns"
else
    in_network=
fi

certs=$(mktemp -d)

cleanup() {
    status=$?
    if [ $status != 0 ]; then
        "$engine" logs "$name" 2>&1 | tail -n 300 || true
    fi
    "$engine" kill "$name" >/dev/null 2>&1 || true
    "$engine" rm -f "$name" >/dev/null 2>&1 || true
    "$engine" network rm "$name" >/dev/null 2>&1 || true
    rm -rf "$certs"
}
trap cleanup EXIT

# issue NAME SUBJECT EXTENSIONS: a certificate by the test CA
issue() {
    openssl req -newkey rsa:2048 -nodes -keyout "$certs/$1.key" -out "$certs/$1.csr" -subj "$2" 2>/dev/null
    printf '%s\n' "$3" > "$certs/$1.ext"
    openssl x509 -req -in "$certs/$1.csr" -CA "$certs/ca.pem" -CAkey "$certs/ca.key" -CAcreateserial \
        -days 2 -sha256 -extfile "$certs/$1.ext" -out "$certs/$1.pem" 2>/dev/null
}

openssl req -x509 -newkey rsa:2048 -nodes -keyout "$certs/ca.key" -out "$certs/ca.pem" -days 2 \
    -subj "/O=isakmp test/CN=CA" 2>/dev/null
openssl x509 -in "$certs/ca.pem" -outform DER -out "$certs/ca.der"
issue gateway "/O=isakmp test/CN=gw.example.com" "subjectAltName=DNS:gw.example.com"
issue client "/O=isakmp test/CN=client" "subjectAltName=email:rsa@example.com"
cat "$certs/client.key" "$certs/client.pem" > "$certs/identity.pem"

# built first, as there may be no way out of the network the tests run in
cargo test --test strongswan --no-run
"$engine" build -q -t isakmp-strongswan "$here"

"$engine" network create "$name" >/dev/null
# AUDIT_WRITE is for PAM; docker grants it by default, podman does not
"$engine" create --name "$name" --network "$name" --cap-add NET_ADMIN --cap-add AUDIT_WRITE isakmp-strongswan >/dev/null
"$engine" cp "$certs/ca.pem" "$name:/etc/swanctl/x509ca/ca.pem"
"$engine" cp "$certs/gateway.pem" "$name:/etc/swanctl/x509/gateway.pem"
"$engine" cp "$certs/gateway.key" "$name:/etc/swanctl/private/gateway.key"
"$engine" start "$name" >/dev/null

tries=0
until "$engine" logs "$name" 2>&1 | grep -q "strongSwan is ready"; do
    tries=$((tries + 1))
    if [ $tries -ge 60 ]; then
        echo "strongSwan did not start" >&2
        exit 1
    fi
    sleep 0.5
done

address=$("$engine" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name")

# shellcheck disable=SC2086 # empty, or a command with its arguments
STRONGSWAN_ADDRESS=$address STRONGSWAN_CERTS=$certs \
    $in_network cargo test --offline --test strongswan -- --ignored "$@"
