#!/bin/sh
# Lance les preuves, puis des versions cassées exprès, qui doivent échouer.
# Usage : sh temoins.sh [chemin de cryptoverif] [bibliothèque sans extension]
CV=${1:-cryptoverif}; LIB=${2:+-lib $2}; T=$(mktemp -d); cp ./*.ocv "$T"; cd "$T" || exit 1
sed 's/return(C3)/return(C2)/' expiration.ocv > casse_piratage_trop_tot.ocv      # piraté avant la destruction
sed 's/return(pk, ct, cookie, victime)/return(pk, ct, cookie, victime, g)/' vol.ocv > casse_cle_navigateur_volee.ocv
sed 's/HMAC(l, r.) = m/true/' vol.ocv > casse_sans_preuve.ocv
for f in *.ocv; do
  if timeout 60 $CV $LIB "$f" 2>&1 | tee "$f.out" | grep -q '^All queries proved'; then r=prouvé; else r="non prouvé"; fi
  grep -q '^Error\|: Error' "$f.out" && r="ERREUR"
  echo "$f : $r"
done
rm -rf "$T"
