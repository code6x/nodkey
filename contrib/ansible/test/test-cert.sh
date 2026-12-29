#!/bin/sh
# test-cert.sh makes a test CA, and a certificate of it for one DNS name.
# It runs as root in a test container. The keys are made here, for the
# test only.
#
#   sh test-cert.sh DIR NAME
#
# It writes DIR/ca.pem, DIR/server.pem and DIR/server.key, and removes the
# key of the CA: so nothing else can be signed with it.

set -eu

[ "$#" -eq 2 ] || {
	echo 'test-cert.sh: give DIR and NAME, such as: sh test-cert.sh /run/test localhost (exit 64)' >&2
	exit 64
}
dir=$1
name=$2
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
	-subj /CN=sealtap-test-ca -keyout "$dir/ca.key" -out "$dir/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name" \
	-keyout "$dir/server.key" -out "$dir/server.csr" 2>/dev/null
printf 'subjectAltName=DNS:%s\n' "$name" >"$dir/ext"
openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
	-CAcreateserial -days 2 -extfile "$dir/ext" -out "$dir/server.pem" 2>/dev/null
rm -f "$dir/ca.key" "$dir/server.csr" "$dir/ext"
