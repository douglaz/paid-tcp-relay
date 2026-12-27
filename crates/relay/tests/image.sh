#!/bin/sh
# image.sh IMAGE : loads the container image and shows that it holds nothing but the program and its files, and
# that it serves as an ordinary user on a read-only root and stops in good order as process 1. It needs Docker
# and OpenSSL, uses no network, and removes the container and the volume that it makes.
set -eu
image=$(docker load --quiet --input "$1")
image=${image#Loaded image: }
live=$(dirname "$0")/live/paid.toml
name=paid-tcp-relay-test-$$
dir=/etc/paid-tcp-relay
files=$(mktemp -d)
trap 'docker rm --force "$name" >/dev/null; docker volume rm "$name" >/dev/null; rm -r "$files"' EXIT

fail() {
  echo "FAIL $*" >&2
  docker logs "$name" >&2 || true
  exit 1
}

# What a relay reads, for the user of the image and nobody else.
sed "s|/run/relay/state|/state|; s|/run/relay/copies|/copies|; s|/run/relay|$dir|" "$live" > "$files/paid.toml"
cat > "$files/request" <<'EOF'
[req]
prompt = no
distinguished_name = name
x509_extensions = extensions
[name]
CN = relay.example
[extensions]
subjectAltName = DNS:relay.example
basicConstraints = critical, CA:FALSE
EOF
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 30 -config "$files/request" \
  -keyout "$files/key.pem" -out "$files/cert.pem" 2>/dev/null
printf '{"valid_until": %s, "own": ["1.0.0.1"], "environment": ["9.9.9.0/24"]}' "$(($(date +%s) + 86400))" \
  > "$files/inventory.json"
printf 'macaroon' > "$files/macaroon"
chmod 600 "$files"/*

docker volume create "$name" >/dev/null
docker create --name "$name" --volume "$name:$dir" "$image" >/dev/null
tar --create --directory "$files" --owner=65532 --group=65532 . | docker cp --quiet - "$name:$dir"

# Docker adds a few empty files of its own.
held=$(docker export "$name" | tar --list | grep -vE '/$|^(\.dockerenv|dev/console|etc/(hostname|hosts|mtab|resolv\.conf))$' | sort)
test "$held" = "bin/paid-tcp-relay
etc/ssl/certs/ca-certificates.crt
licenses/LICENSE-APACHE
licenses/LICENSE-MIT
licenses/THIRD-PARTY-NOTICES.txt" || fail "other files than expected: $held"
test "$(docker inspect --format '{{.Config.User}}' "$name")" = 65532:65532 || fail "the user"
docker rm "$name" >/dev/null

# `run ARGUMENTS` starts it the way the operator's document says.
run() {
  docker run --name "$name" --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /state:uid=65532,gid=65532,mode=0700 --tmpfs /copies:uid=65532,gid=65532,mode=0700 \
    --volume "$name:$dir:ro" "$@"
}
# The authorities in the image are found, and they did not issue this certificate.
if said=$(run "$image" check-config --config paid.toml 2>&1); then fail "any certificate is good"; fi
case $said in *"system certificate bundle"*) fail "no authorities: $said" ;; *certificate*) ;; *) fail "$said" ;; esac
docker rm "$name" >/dev/null

run --detach --env "SSL_CERT_FILE=$dir/cert.pem" "$image" >/dev/null
tries=0
until docker exec "$name" /bin/paid-tcp-relay health --config paid.toml --probe ready; do
  tries=$((tries + 1))
  test "$tries" -lt 50 || fail "not ready"
  sleep 0.2
done
docker stop --time 20 "$name" >/dev/null
# 143 or 137 here would be the signal, and not an end of its own.
code=$(docker inspect --format '{{.State.ExitCode}}' "$name")
test "$code" = 0 || fail "exit code $code after SIGTERM"
echo "PASS $image"
