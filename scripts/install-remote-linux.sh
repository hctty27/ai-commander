#!/bin/sh
# Online bootstrap for the published v0.1.0-preview.1 Linux x86_64 package.
# Run only after independently checking this bootstrap's SHA-256.
set -eu
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
[ "$(id -u)" != 0 ] && [ "$(id -g)" != 0 ] || fail 'Use a dedicated non-root account (not sudo).'
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || fail 'This preview supports Linux x86_64 only.'
for cmd in curl tar sha256sum mktemp sort awk cmp; do command -v "$cmd" >/dev/null 2>&1 || fail "Missing required command: $cmd"; done

version=v0.1.0-preview.1
url=https://github.com/hctty27/ai-commander/releases/download/v0.1.0-preview.1/ai-commander-v0.1.0-preview.1-linux-x86_64-agent.tar.gz
archive_sha=76538f53e72d2ae8605c1aaf14ff34b7e9daed02bca2e90c88e636479397adc9
case "${HOME-}" in /*) ;; *) fail 'HOME must be an absolute directory.';; esac
home=$(CDPATH= cd -- "$HOME" && pwd -P) || fail 'Invalid HOME directory.'
[ "$home" != / ] || fail 'Invalid HOME directory.'
prefix="$home/.local/share/ai-commander"
root="$home/aic-allowed"
name=$(hostname | tr -cd 'A-Za-z0-9._-' | cut -c1-63)
[ -n "$name" ] || name=linux-device
relay=https://ai-commander.hcsi.cc
install_only=0
custom_root=0
while [ "$#" -gt 0 ]; do
    case "$1" in
      --name|--root|--relay)
        [ "$#" -ge 2 ] && [ -n "$2" ] || fail "Missing value for $1"
        case "$1" in
          --name) name=$2;;
          --root) root=$2; custom_root=1;;
          --relay) relay=$2;;
        esac
        shift 2;;
      --install-only) install_only=1; shift;;
      *) fail 'Usage: install-remote-linux.sh [--name NAME] [--root EXISTING_ABS_DIR] [--relay URL] [--install-only]';;
    esac
done
case "$name" in ''|*[!A-Za-z0-9._-]*) fail 'Device name must contain only letters, numbers, dots, underscores or hyphens.';; esac
[ "${#name}" -le 63 ] || fail 'Device name is too long.'
case "$relay" in
    https://ai-commander.hcsi.cc) remote_https=1;;
    http://127.0.0.1:*) remote_https=0;;
    *) fail 'Use the published HTTPS relay or an explicitly selected literal IPv4 loopback test relay.';;
esac
case "$root" in /*) ;; *) fail 'The authorized root must be absolute.';; esac
if [ "$custom_root" = 1 ]; then
    root=$(CDPATH= cd -- "$root" && pwd -P) || fail 'Custom root must exist.'
elif [ -e "$root" ] || [ -L "$root" ]; then
    [ -d "$root" ] && [ ! -L "$root" ] || fail 'Unsafe default authorized root.'
    [ "$(CDPATH= cd -- "$root" && pwd -P)" = "$root" ] || fail 'Unsafe default root path.'
fi
[ "$root" != / ] || fail 'Refusing the filesystem root.'
case "$prefix/" in "$root/"*) fail 'Installation path overlaps authorized root.';; esac
case "$root/" in "$prefix/"*) fail 'Authorized root overlaps installation path.';; esac
[ ! -e "$prefix" ] && [ ! -L "$prefix" ] || fail 'Installation exists; stop and use the documented explicit upgrade procedure instead.'
for dir in "$home/.local" "$home/.local/share"; do
    if [ -e "$dir" ] || [ -L "$dir" ]; then
        [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(CDPATH= cd -- "$dir" && pwd -P)" = "$dir" ] || fail "Unsafe install parent: $dir"
    fi
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/aic-remote.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
archive="$tmp/package.tar.gz"
# Only HTTPS transfers and redirects, bounded download; never run network text.
curl -fLSs --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180 -o "$archive" "$url" || fail 'Package download failed.'
printf '%s  %s\n' "$archive_sha" "$archive" | sha256sum -c - || fail 'Release package checksum mismatch; nothing installed.'
# Exact archived filenames and regular files only. Materialize only the checked
# executable, never extract a directory tree or archive-supplied paths.
printf '%s\n' BUILD-INFO.txt LICENSE PREVIEW-NOTES.md SHA256SUMS agent device-install.md install-linux.sh | LC_ALL=C sort > "$tmp/expected"
tar -tzf "$archive" | LC_ALL=C sort > "$tmp/actual"
cmp -s "$tmp/expected" "$tmp/actual" || fail 'Unexpected archive contents.'
tar -tvzf "$archive" | awk 'substr($0,1,1)!="-" {exit 1} END {if(NR!=7)exit 1}' || fail 'Archive contains nonregular entries.'
tar -xOzf "$archive" SHA256SUMS > "$tmp/inner"
digest=$(awk '$2=="agent" && length($1)==64 && $1 !~ /[^0-9a-f]/ {n++; h=$1} END {if(n!=1)exit 1; print h}' "$tmp/inner") || fail 'Invalid agent checksum manifest.'
tar -xOzf "$archive" agent > "$tmp/agent"
printf '%s  %s\n' "$digest" "$tmp/agent" | sha256sum -c - || fail 'Agent checksum mismatch.'
chmod 700 "$tmp/agent"

printf '\nAI Commander %s (preview)\nRelay: %s\nDevice: %s\nInstall: %s\nAuthorized files (read-only): %s\nNo shell commands, auto-start or admin privileges will be enabled.\nType install to confirm: ' "$version" "$relay" "$name" "$prefix" "$root" >/dev/tty || fail 'A local terminal is required.'
IFS= read -r answer </dev/tty || fail 'No confirmation received.'
[ "$answer" = install ] || fail 'Cancelled; nothing installed.'
# Repeat path checks just before installing. Native installation additionally
# checks the canonical root, parent, digest, and no-clobber policy.
[ ! -e "$prefix" ] && [ ! -L "$prefix" ] || fail 'Installation already exists.'
for dir in "$home/.local" "$home/.local/share"; do
    if [ ! -e "$dir" ] && [ ! -L "$dir" ]; then mkdir -m 700 -- "$dir"; fi
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(CDPATH= cd -- "$dir" && pwd -P)" = "$dir" ] || fail "Unsafe install parent: $dir"
done
if [ "$custom_root" = 0 ] && [ ! -e "$root" ] && [ ! -L "$root" ]; then mkdir -m 700 -- "$root"; fi
[ -d "$root" ] && [ ! -L "$root" ] && [ "$(CDPATH= cd -- "$root" && pwd -P)" = "$root" ] || fail 'Unsafe authorized root.'
set -- install --prefix "$prefix" --sha256 "$digest" --relay "$relay" --root "$root" --name "$name"
[ "$remote_https" = 0 ] || set -- "$@" --allow-remote-https
"$tmp/agent" "$@" || fail 'Native installation failed.'
printf '\nInstalled verified agent at %s/agent\n' "$prefix"
[ "$install_only" = 0 ] || exit 0
rm -rf -- "$tmp"
trap - EXIT HUP INT TERM
printf '%s\n' 'Starting foreground pairing. Verify the code in the authenticated dashboard.'
exec "$prefix/agent" remote
