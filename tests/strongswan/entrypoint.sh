#!/bin/sh
# Starts strongSwan with the network the tests ping behind it.
set -e

ip address add 10.98.0.1/24 dev lo

/usr/lib/ipsec/charon &
charon=$!
trap 'kill $charon' TERM INT

tries=0
until swanctl --stats >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ $tries -lt 50 ] || exit 1
    sleep 0.2
done

swanctl --load-all
echo "strongSwan is ready"
wait $charon
