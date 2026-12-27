#!/bin/sh
# Online bootstrap for the operator-approved current Linux x86_64 release.
# Use only the authenticated service or independently verify this exact script.
set -eu
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
[ "$(id -u)" != 0 ] && [ "$(id -g)" != 0 ] || fail 'Use a dedicated non-root account (not sudo).'
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || fail 'This preview supports Linux x86_64 only.'
for cmd in curl tar sha256sum mktemp sort awk cmp stat; do command -v "$cmd" >/dev/null 2>&1 || fail "Missing required command: $cmd"; done

# This current-route script is a separate artifact. The versioned preview.1
# bootstrap is immutable. The operator changes these pins only after an
# actual release is approved and its exact public archive is verified.
version=v0.1.0-preview.1
archive_sha=76538f53e72d2ae8605c1aaf14ff34b7e9daed02bca2e90c88e636479397adc9
agent_sha=aa7c1f9b8a454b6f2ce2855116dc0deb18bad4abd9e8eaa450aa33a9adb2d74a
# preview.1 predates the native locked expected-hash guard. No changed
# installed binary can be upgraded until a verified CAS-capable release exists.
cas=0
# Other approved release tags and exact installed agent SHA-256s. One pair
# per line; retain historical pins when approving a new target. No discovery
# through GitHub latest, environment variables, CLI or local version claims.
history=''
# Exact semver subset this project publishes: vMAJOR.MINOR.PATCH[-preview.N].
# Decimal strings are compared without integer-size or floating-point overflow.
release_cmp() {
  LC_ALL=C awk -v a="$1" -v b="$2" '
    function dec(x,y) {
      if(length(x)!=length(y)) return length(x)<length(y)?-1:1
      return ("x"x)<("x"y)?-1:(("x"x)>("x"y)?1:0)
    }
    function valid(v) {
      return v ~ /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-preview\.(0|[1-9][0-9]*))?$/
    }
    BEGIN {
      if (!valid(a)||!valid(b)) exit 2
      split(substr(a,2),x,/[-.]/); split(substr(b,2),y,/[-.]/)
      for(i=1;i<=3;i++) if (d=dec(x[i],y[i])) { print d; exit }
      if(x[4]=="" && y[4]!="") print 1
      else if(x[4]!="" && y[4]=="") print -1
      else if(x[4]=="") print 0
      else print dec(x[5],y[5])
    }'
}
[ "$(release_cmp "$version" "$version")" = 0 ] || fail 'Invalid approved release tag.'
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
custom_name=0
custom_relay=0
while [ "$#" -gt 0 ]; do
    case "$1" in
      --name|--root|--relay)
        [ "$#" -ge 2 ] && [ -n "$2" ] || fail "Missing value for $1"
        case "$1" in
          --name) name=$2; custom_name=1;;
          --root) root=$2; custom_root=1;;
          --relay) relay=$2; custom_relay=1;;
        esac
        shift 2;;
      --install-only) install_only=1; shift;;
      *) fail 'Usage: install-remote-linux.sh [--name NAME] [--root EXISTING_ABS_DIR] [--relay URL] [--install-only]';;
    esac
done
# Validate fresh install arguments before network transfer (existing state is
# validated by its own stored policy instead).
if [ ! -e "$prefix" ] && [ ! -L "$prefix" ]; then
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
    for dir in "$home/.local" "$home/.local/share"; do
        if [ -e "$dir" ] || [ -L "$dir" ]; then
            [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(CDPATH= cd -- "$dir" && pwd -P)" = "$dir" ] || fail "Unsafe install parent: $dir"
        fi
    done
fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/aic-remote.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

fetch_release() {
    tag=$1; outer=$2; dst=$3
    [ "$(release_cmp "$tag" "$tag")" = 0 ] || fail 'Invalid approved release tag.'
    case "$outer" in *[!0-9a-f]*) fail 'Invalid approved release checksum.';; esac
    [ "${#outer}" = 64 ] || fail 'Invalid approved release checksum.'
    mkdir -- "$dst" || fail 'Cannot prepare private download.'
    url="https://github.com/hctty27/ai-commander/releases/download/$tag/ai-commander-$tag-linux-x86_64-agent.tar.gz"
    archive="$dst/package.tar.gz"
    curl -fLSs --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180 -o "$archive" "$url" || fail 'Package download failed.'
    printf '%s  %s\n' "$outer" "$archive" | sha256sum -c - >&2 || fail 'Release package checksum mismatch; nothing installed.'
    printf '%s\n' BUILD-INFO.txt LICENSE PREVIEW-NOTES.md SHA256SUMS agent device-install.md install-linux.sh | LC_ALL=C sort > "$dst/expected"
    tar -tzf "$archive" > "$dst/list" || fail 'Could not list archive.'
    LC_ALL=C sort "$dst/list" > "$dst/actual" || fail 'Could not sort archive listing.'
    cmp -s "$dst/expected" "$dst/actual" || fail 'Unexpected archive contents.'
    tar -tvzf "$archive" > "$dst/types" || fail 'Could not inspect archive entries.'
    awk 'substr($0,1,1)!="-" {exit 1} END {if(NR!=7)exit 1}' "$dst/types" || fail 'Archive contains nonregular entries.'
    tar -xOzf "$archive" SHA256SUMS > "$dst/inner" || fail 'Could not read release manifest.'
    sum=$(awk '$2=="agent" && length($1)==64 && $1 !~ /[^0-9a-f]/ {n++; h=$1} END {if(n!=1)exit 1; print h}' "$dst/inner") || fail 'Invalid agent checksum manifest.'
    tar -xOzf "$archive" agent > "$dst/agent" || fail 'Could not read release executable.'
    printf '%s  %s\n' "$sum" "$dst/agent" | sha256sum -c - >&2 || fail 'Agent checksum mismatch.'
    chmod 700 "$dst/agent" || fail 'Cannot prepare verified executable.'
    printf '%s\n' "$sum"
}
installed_hash() {
    # Never run an executable obtained from the installation itself.
    [ -d "$prefix" ] && [ ! -L "$prefix" ] &&
      [ "$(CDPATH= cd -- "$prefix" && pwd -P)" = "$prefix" ] &&
      [ -f "$prefix/agent" ] && [ ! -L "$prefix/agent" ] ||
      fail 'Installation exists but is not a verified private installation.'
    # The verified candidate also checks ownership, mode, nlink and stored
    # launch metadata. Bound hashes of ordinary local binaries beforehand.
    [ "$(stat -c '%u' -- "$prefix")" = "$(id -u)" ] &&
      [ "$(stat -c '%u:%h' -- "$prefix/agent")" = "$(id -u):1" ] &&
      [ "$(stat -c '%s' -- "$prefix/agent")" -le 536870912 ] ||
      fail 'Installation exists but has unsafe ownership, link count or size.'
    sha256sum -- "$prefix/agent" | awk '{print $1}'
}
target="$tmp/target"
digest=$(fetch_release "$version" "$archive_sha" "$target") || fail 'Approved package could not be verified.'
[ "$digest" = "$agent_sha" ] || fail 'Approved executable pin does not match the verified package manifest.'
if [ -e "$prefix" ] || [ -L "$prefix" ]; then
    [ "$custom_root" = 0 ] && [ "$custom_name" = 0 ] && [ "$custom_relay" = 0 ] || fail 'An existing install retains its own root, name and relay; rerun without those flags.'
    old_digest=$(installed_hash) || fail 'Cannot confirm installed version.'
    old_version=
    if [ "$old_digest" = "$digest" ]; then
        old_version=$version
    else
        while IFS=' ' read -r old_tag old_sum rest; do
            [ -n "$old_tag" ] || continue
            [ -n "$old_sum" ] && [ -z "$rest" ] || fail 'Invalid approved release history.'
            [ "$(release_cmp "$old_tag" "$old_tag")" = 0 ] || fail 'Invalid release history tag.'
            case "$old_sum" in *[!0-9a-f]*) fail 'Invalid release history checksum.';; esac
            [ "${#old_sum}" = 64 ] || fail 'Invalid release history checksum.'
            if [ "$old_digest" = "$old_sum" ]; then
                [ -z "$old_version" ] || fail 'Installed release identity is ambiguous.'
                old_version=$old_tag
            fi
        done <<EOF
$history
EOF
    fi
    [ -n "$old_version" ] || fail 'Installation exists; installed release cannot be proved from approved package checksums. No upgrade.'
    relation=$(release_cmp "$old_version" "$version") || fail 'Cannot compare release tags.'
    [ "$relation" != 1 ] || fail 'Installed release is newer; refusing downgrade.'
    [ "$relation" != 0 ] || [ "$old_digest" = "$digest" ] || fail 'Same release tag has conflicting executable checksums; no upgrade.'
    recovery=0
    if [ -e "$prefix/.upgrade.json" ] || [ -L "$prefix/.upgrade.json" ]; then
        recovery=1
    else
        "$target/agent" service --prefix "$prefix" >/dev/null || fail 'Installation exists but its private launch configuration could not be verified; no upgrade.'
        if [ "$relation" = 0 ]; then
            printf '%s\n' "Already up to date: $version. Local state unchanged."
            exit 0
        fi
    fi
    [ "$cas" = 1 ] || fail 'This approved release predates guarded repeat-install upgrades. Use the documented exact-artifact manual recovery procedure if interrupted; no automatic replacement.'
    if [ "$recovery" = 1 ]; then
        printf '\nAn interrupted upgrade exists. Only the same approved target may complete it.\nTarget: %s\nType upgrade to confirm: ' "$version" >/dev/tty || fail 'A local terminal is required.'
    else
        printf '\nInstalled: %s\nApproved newer release: %s\nLocal pairing, configuration and permissions will be retained.\nThe device and any configured service must be stopped by you first; this installer will not stop or restart them.\nType upgrade to confirm: ' "$old_version" "$version" >/dev/tty || fail 'A local terminal is required.'
    fi
    IFS= read -r answer </dev/tty || fail 'No confirmation received.'
    [ "$answer" = upgrade ] || fail 'Cancelled; no local state changed.'
    [ "$(installed_hash)" = "$old_digest" ] || fail 'Installed executable changed; rerun after reviewing current state.'
    if ! "$target/agent" upgrade --prefix "$prefix" --sha256 "$digest" --from-sha256 "$old_digest"; then
        fail 'Upgrade failed or interrupted. If running, stop the agent/service yourself, then retry. If a recovery journal remains, retry the exact same verified release; do not remove it or force rollback.'
    fi
    printf '%s\n' "Installed verified release $version. Pairing and configuration retained; restart your existing foreground agent or service yourself."
    exit 0
fi
printf '\nAI Commander %s\nRelay: %s\nDevice: %s\nInstall: %s\nAuthorized files (read-only): %s\nNo shell commands, auto-start or admin privileges will be enabled.\nType install to confirm: ' "$version" "$relay" "$name" "$prefix" "$root" >/dev/tty || fail 'A local terminal is required.'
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
"$target/agent" "$@" || fail 'Native installation failed.'
printf '\nInstalled verified agent at %s/agent\n' "$prefix"
[ "$install_only" = 0 ] || exit 0
rm -rf -- "$tmp"
trap - EXIT HUP INT TERM
printf '%s\n' 'Starting foreground pairing. Verify the code in the authenticated dashboard.'
exec "$prefix/agent" remote
