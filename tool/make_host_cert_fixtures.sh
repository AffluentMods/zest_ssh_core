#!/usr/bin/env bash
# Makes the host certificate fixtures of test/fixtures/host-certs with
# OpenSSH's own ssh-keygen, for test/src/ssh_host_certificate_test.dart.
#
# The certificates are made over the host keys already in test/fixtures (test
# keys of no server), by certificate authorities made here for the purpose.
# The authorities' private keys are made in a folder of their own and deleted
# at the end: only their public keys and the certificates are kept.
#
#   tool/make_host_cert_fixtures.sh
#
# Needs ssh-keygen from OpenSSH 8.2 or newer (Linux or WSL).
set -eu

here="$(cd "$(dirname "$0")/.." && pwd)"
out="$here/test/fixtures/host-certs"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

host_ed25519="$here/test/fixtures/ssh-ed25519/ssh_host_ed25519_key.pub"
host_rsa="$here/test/fixtures/ssh-rsa/ssh_host_rsa_key.pub"
host_p256="$here/test/fixtures/ecdsa-sha2-nistp256/ssh_host_ecdsa_key.pub"
host_p384="$here/test/fixtures/ecdsa-sha2-nistp384/ssh_host_ecdsa_key.pub"
host_p521="$here/test/fixtures/ecdsa-sha2-nistp521/ssh_host_ecdsa_key.pub"

# The authorities.
ssh-keygen -q -t ed25519 -N "" -C "test host ca ed25519" -f "$work/ca_ed25519"
ssh-keygen -q -t ed25519 -N "" -C "test host ca other" -f "$work/ca_other"
ssh-keygen -q -t rsa -b 3072 -N "" -C "test host ca rsa" -f "$work/ca_rsa"
ssh-keygen -q -t ecdsa -b 384 -N "" -C "test host ca p384" -f "$work/ca_p384"
for ca in ca_ed25519 ca_other ca_rsa ca_p384; do cp "$work/$ca.pub" "$out/$ca.pub"; done

principals="server.test.example,10.50.0.10"

# sign NAME CA HOSTKEY [ssh-keygen options...]
sign() {
  local name="$1" ca="$2" key="$3"
  shift 3
  # The key without the comment it was made with.
  awk '{print $1, $2, "test host"}' "$key" > "$work/$name.pub"
  ssh-keygen -q -s "$work/$ca" -I "$name" "$@" "$work/$name.pub"
  cp "$work/$name-cert.pub" "$out/$name-cert.pub"
}

# Good certificates, one of each kind of host key, that never end.
sign ed25519 ca_ed25519 "$host_ed25519" -h -n "$principals" -z 1001 -V always:forever
sign rsa ca_ed25519 "$host_rsa" -h -n "$principals" -z 1002 -V always:forever
sign p256 ca_ed25519 "$host_p256" -h -n "$principals" -z 1003 -V always:forever
sign p384 ca_ed25519 "$host_p384" -h -n "$principals" -z 1004 -V always:forever
sign p521 ca_ed25519 "$host_p521" -h -n "$principals" -z 1005 -V always:forever

# Good, signed by an RSA authority with SHA-512 and SHA-256, and by an ECDSA one.
sign by_rsa_sha512 ca_rsa "$host_ed25519" -h -n "$principals" -t rsa-sha2-512 -V always:forever
sign by_rsa_sha256 ca_rsa "$host_ed25519" -h -n "$principals" -t rsa-sha2-256 -V always:forever
sign by_p384 ca_p384 "$host_ed25519" -h -n "$principals" -V always:forever

# Signed by an RSA authority with SHA-1: not taken.
sign by_rsa_sha1 ca_rsa "$host_ed25519" -h -n "$principals" -t ssh-rsa -V always:forever

# Signed by another authority.
sign other_ca ca_other "$host_ed25519" -h -n "$principals" -V always:forever

# A user's certificate over the host's key.
sign user_cert ca_ed25519 "$host_ed25519" -n "$principals" -V always:forever

# Times: ended in 2020, starting in 2100, and a window of one day in 2030
# (for a test clock).
sign expired ca_ed25519 "$host_ed25519" -h -n "$principals" -V 20200101:20200102
sign not_yet ca_ed25519 "$host_ed25519" -h -n "$principals" -V 21000101:21010101
sign window_2030 ca_ed25519 "$host_ed25519" -h -n "$principals" -V 20300101000000Z:20300102000000Z

# Principals: another name only, and none at all.
sign wrong_principal ca_ed25519 "$host_ed25519" -h -n other.test.example -V always:forever
sign no_principals ca_ed25519 "$host_ed25519" -h -V always:forever

# A critical option, which a host certificate has none of.
sign critical ca_ed25519 "$host_ed25519" -h -n "$principals" -O critical:verify-required -V always:forever

# An extension, which is passed over.
sign extension ca_ed25519 "$host_ed25519" -h -n "$principals" -O extension:test@zestssh.example=x -V always:forever

ls -1 "$out"
