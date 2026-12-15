#!/bin/sh
# Downloads a release's happy-supervisor and happy-supervisor-boot for this machine into $1 and
# checks them the way install.sh does: SHA256SUMS against the release key with minisign, then
# both binaries against SHA256SUMS. Run while the image builds; nothing outside $1 is written.
#
#   fetch-release.sh <dir> [<version>]
#
# Without a version it takes the one releases/latest names. HAPPY_INSTALL_BASE serves releases
# from elsewhere. It writes the version it fetched to <dir>/VERSION.
set -eu

BASE="${HAPPY_INSTALL_BASE:-https://get.happy.engineering}"
# The release signing key (minisign key ID 349DDAD36F92423A), as in install.sh.
MINISIGN_PUBKEY="RWQ6QpJv09qdNGB9/hp7j8OjguWGLTtuvAO/d34LiFGJPzFtF2bkY1Lr"

fail() {
  echo "fetch-release: $1" >&2
  exit 1
}

work="${1:?usage: fetch-release.sh <dir> [<version>]}"
version="${2:-}"
case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) fail "unsupported architecture $(uname -m): releases are built for x86_64 and aarch64" ;;
esac
fetch() { curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"; }
sha256() { sha256sum "$1" | cut -d' ' -f1; }

mkdir -p "$work"
if [ -z "$version" ]; then
  fetch "$BASE/releases/latest" "$work/latest"
  version=$(tr -d ' \r\n' <"$work/latest")
  rm -f "$work/latest"
fi
case "$version" in
  *[!0-9A-Za-z.+-]* | "") fail "bad version '$version'" ;;
esac
boot="happy-supervisor-boot-linux-$arch"
supervisor="happy-supervisor-linux-$arch"
fetch "$BASE/releases/$version/SHA256SUMS" "$work/SHA256SUMS"
fetch "$BASE/releases/$version/SHA256SUMS.minisig" "$work/SHA256SUMS.minisig"
minisign -Vqm "$work/SHA256SUMS" -x "$work/SHA256SUMS.minisig" -P "$MINISIGN_PUBKEY" ||
  fail "SHA256SUMS is not signed by the release key"
# The hash SHA256SUMS names for $1, or nothing.
listed() {
  awk -v f="$1" '$2 == f || $2 == "*" f { print $1 }' "$work/SHA256SUMS"
}
for file in "$boot" "$supervisor"; do
  expected=$(listed "$file")
  [ -n "$expected" ] || fail "release $version has no $file"
  fetch "$BASE/releases/$version/$file" "$work/$file"
  [ "$(sha256 "$work/$file")" = "$expected" ] || fail "checksum mismatch for $file"
done
chmod 755 "$work/$boot" "$work/$supervisor"
echo "$version" >"$work/VERSION"
echo "fetched happy-supervisor $version (linux-$arch), signed by the release key"
