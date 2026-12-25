#!/bin/sh
# Imports sample files into the stores of NSS (Firefox, Chromium on Linux) and Java: import-linux.sh <directory>
set -eu
password=$(cat "$1/password.txt")
work=$(mktemp -d)
certutil -N -d "sql:$work" --empty-password

for file in "$1"/*.p12; do
    name=$(basename "$file" .p12)
    echo "$name"
    pk12util -i "$file" -d "sql:$work" -W "$password" -K ""
    keytool -list -keystore "$file" -storetype PKCS12 -storepass "$password" | grep PrivateKeyEntry
done

test "$(certutil -K -d "sql:$work" | grep -c '^<')" -eq "$(ls "$1"/*.p12 | wc -l)"
certutil -L -d "sql:$work"
