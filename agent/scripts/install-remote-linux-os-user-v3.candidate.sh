#!/bin/sh
# FUTURE-ONLY dormant OS-account installer scaffold; not a served route.
# This entire subshell is parsed before curl | sh can mutate local state.
(
set -eu
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
uid=$(id -u); gid=$(id -g)
[ "$uid" != 0 ] && [ "$gid" != 0 ] || fail 'Use your ordinary non-root account (not sudo).'
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || fail 'Linux x86_64 only.'
for cmd in curl tar sha256sum mktemp sort awk cmp stat grep iconv; do command -v "$cmd" >/dev/null 2>&1 || fail "Missing required command: $cmd"; done
# Static release-operator trust values; deliberately impossible to activate.
version=UNAPPROVED
archive_sha=UNAPPROVED
agent_sha=UNAPPROVED
native_scope=0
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

[ "$native_scope" = 3 ] || fail 'Future dormant OS-user installer is not approved.'
[ "$(release_cmp "$version" v0.1.0)" = 1 ] || fail 'A newer explicitly approved v3 package is required.'
case "$archive_sha" in *[!0-9a-f]*) fail 'Invalid archive pin.';; esac
case "$agent_sha" in *[!0-9a-f]*) fail 'Invalid executable pin.';; esac
[ "${#archive_sha}" = 64 ] && [ "${#agent_sha}" = 64 ] || fail 'Missing package pins.'
[ "$archive_sha" != 6e797ab122ad2ff617f61342bad4379e6e1d849d6034deddfd1d5ef30bc58b0c ] &&
[ "$agent_sha" != 4e079da791f67e8a22c5bceb3625c694221cdb052fdf061835fe09dd32ea33ba ] || fail 'The published v0.1.0 package cannot enable v3.'
[ "$archive_sha" != 76538f53e72d2ae8605c1aaf14ff34b7e9daed02bca2e90c88e636479397adc9 ] &&
[ "$agent_sha" != aa7c1f9b8a454b6f2ce2855116dc0deb18bad4abd9e8eaa450aa33a9adb2d74a ] || fail 'Preview.1 cannot enable v3.'
[ "$#" = 0 ] || fail 'This future fresh-install candidate takes no arguments.'
canonical_directory() {
    raw=$(CDPATH= cd -- "$1" && pwd -P && printf '.') || return 1
    raw=${raw%.}
    nl='
'
    case "$raw" in *"$nl") raw=${raw%"$nl"};; *) return 1;; esac
    if printf '%s' "$raw" | LC_ALL=C grep -q '[[:cntrl:]]'; then return 1; fi
    printf '%s\n' "$raw"
}

# Reject any control character, invalid UTF-8 and ambiguous path quoting;
# UTF-8 C1 controls are byte matched in the C locale.
safe_path() {
    printf '%s' "$1" | iconv -f UTF-8 -t UTF-8 >/dev/null || return 1
    if printf '%s' "$1" | LC_ALL=C awk 'BEGIN{bad=0} /\302[\200-\237]/{bad=1} END{exit !bad}'; then return 1; fi
}
case "${HOME-}" in /*) ;; *) fail 'HOME must be absolute.';; esac
home=$(canonical_directory "$HOME") || fail 'Invalid HOME.'
[ "$home" != / ] && safe_path "$home" || fail 'Invalid HOME.'
cwd=$(canonical_directory .) || fail 'Invalid current directory.'
[ "$cwd" != / ] || cwd=$home
safe_path "$cwd" || fail 'Invalid working directory.'
prefix="$home/.local/share/ai-commander"
name=$(hostname | tr -cd 'A-Za-z0-9._-' | cut -c1-63)
[ -n "$name" ] || name=linux-device
relay=https://ai-commander.hcsi.cc
[ ! -e "$prefix" ] && [ ! -L "$prefix" ] || fail 'An installation already exists. No changes made; existing permission grant and pairing retained. A separate verified update workflow is required.'
for dir in "$home/.local" "$home/.local/share"; do
    if [ -e "$dir" ] || [ -L "$dir" ]; then
        [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(canonical_directory "$dir")" = "$dir" ] && [ "$(stat -c %u "$dir")" = "$uid" ] || fail "Unsafe installation parent."
    fi
done
tmp=$(mktemp -d "/tmp/aic-os-user.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
archive="$tmp/package.tar.gz"
url="https://github.com/hctty27/ai-commander/releases/download/$version/ai-commander-$version-linux-x86_64-agent.tar.gz"
curl -fLSs --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180 -o "$archive" "$url" || fail 'Package download failed.'
printf '%s  %s\n' "$archive_sha" "$archive" | sha256sum -c - >&2 || fail 'Package checksum mismatch.'
printf '%s\n' BUILD-INFO.txt LICENSE PREVIEW-NOTES.md SHA256SUMS agent device-install.md install-linux.sh | LC_ALL=C sort > "$tmp/expected"
tar -tzf "$archive" > "$tmp/list"
LC_ALL=C sort "$tmp/list" > "$tmp/actual"
cmp -s "$tmp/expected" "$tmp/actual" || fail 'Unexpected archive members.'
tar -tvzf "$archive" > "$tmp/types"
awk 'substr($0,1,1)!="-" {exit 1} END {if(NR!=7)exit 1}' "$tmp/types" || fail 'Archive contains nonregular entries.'
mkdir "$tmp/extracted"
for member in BUILD-INFO.txt LICENSE PREVIEW-NOTES.md SHA256SUMS agent device-install.md install-linux.sh; do
    tar -xOzf "$archive" "$member" > "$tmp/extracted/$member"
done
LC_ALL=C awk '
  length($1)!=64 || $1 ~ /[^0-9a-f]/ || $0 != $1 "  " $2 {exit 1}
  $2 !~ /^(BUILD-INFO\.txt|LICENSE|PREVIEW-NOTES\.md|agent|device-install\.md|install-linux\.sh)$/ || seen[$2]++ {exit 1}
  END{if(NR!=6)exit 1}
' "$tmp/extracted/SHA256SUMS" || fail 'Invalid inner manifest.'
(CDPATH= cd "$tmp/extracted"; sha256sum -c SHA256SUMS >&2) || fail 'Inner checksum mismatch.'
binary="$tmp/extracted/agent"
[ "$(sha256sum "$binary" | awk '{print $1}')" = "$agent_sha" ] || fail 'Executable pin mismatch.'
chmod 0700 "$binary"
# One explicit local consent. This records dormant intent, not an active
# file/terminal permission grant; future active policy needs independent proof.
printf '\nFuture AI Commander local installation\nAccount UID: %s\nDefault working directory: %s\nInstall path: %s\nDevice: %s\nRelay: %s\nRequested future scope: files and ordinary terminal commands available to this OS account, not elevated/root access. ChatGPT action approvals remain separate. This candidate records only consent and verifies a dormant pairing grant; it does not start a tool connection or enable background/boot services.\nType install to confirm: ' "$uid" "$cwd" "$prefix" "$name" "$relay" >/dev/tty || fail 'Local terminal required.'
IFS= read -r answer </dev/tty || fail 'No local confirmation.'
[ "$answer" = install ] || fail 'Cancelled; no installed state.'
# Only create ordinary-account parents after consent; native validates and
# creates the fresh prefix itself with exact modes and no existing state.
for dir in "$home/.local" "$home/.local/share"; do
    [ -e "$dir" ] || mkdir -- "$dir" || fail 'Cannot create installation parent.'
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(canonical_directory "$dir")" = "$dir" ] && [ "$(stat -c %u "$dir")" = "$uid" ] || fail 'Unsafe installation parent.'
done
[ ! -e "$prefix" ] && [ ! -L "$prefix" ] || fail 'Installation appeared; no scope changes.'
"$binary" install --prefix "$prefix" --sha256 "$agent_sha" --relay "$relay" --allow-remote-https --root "$cwd" --name "$name" --access-mode os-user --confirm-os-user-access || fail 'Dormant install failed; no fallback or service startup.'
# Exact canonical serde JSON equals the only permitted fresh receipt. Encode
# local path bytes as JSON strings without shell eval or interpreting escapes.
jq_string() {
    LC_ALL=C AIC_JSON_INPUT="$1" awk 'BEGIN{v=ENVIRON["AIC_JSON_INPUT"];printf "\"";for(i=1;i<=length(v);i++){c=substr(v,i,1);if(c=="\\" || c=="\"")printf "\\";printf "%s",c}printf "\""}'
}
cwd_json=$(jq_string "$cwd"); name_json=$(jq_string "$name")
relay_json=$(jq_string "$relay/"); origin_json=$(jq_string "$relay")
printf '{\n  "version": 3,\n  "relay": %s,\n  "root": %s,\n  "name": %s,\n  "sha256": "%s",\n  "allow_write": false,\n  "allow_remote_https": true,\n  "commands": [],\n  "os_user_grant": {\n    "access_mode": "os-user",\n    "consent_version": 1,\n    "consent_subject": "uid:%s",\n    "cwd": %s,\n    "relay_origin": %s\n  }\n}' "$relay_json" "$cwd_json" "$name_json" "$agent_sha" "$uid" "$cwd_json" "$origin_json" > "$tmp/expected-launch"
private_exact() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u:%a:%h' "$1")" = "$uid:$2:1" ]
}
verify_install() {
    [ -d "$prefix" ] && [ ! -L "$prefix" ] && [ "$(canonical_directory "$prefix")" = "$prefix" ] && [ "$(stat -c '%u:%a' "$prefix")" = "$uid:700" ] &&
    private_exact "$prefix/launch.json" 600 && private_exact "$prefix/agent" 700 &&
    [ "$(stat -c %s "$prefix/launch.json")" = "$(stat -c %s "$tmp/expected-launch")" ] &&
    cmp -s "$tmp/expected-launch" "$prefix/launch.json" &&
    [ "$(sha256sum "$prefix/agent" | awk '{print $1}')" = "$agent_sha" ]
}
verify_install || fail 'Fresh dormant installation receipt or binary identity mismatch; no pairing attempted.'
for path in state os-user-pair.json .upgrade.json; do
    [ ! -e "$prefix/$path" ] && [ ! -L "$prefix/$path" ] || fail 'Unexpected state in fresh install.'
done
"$prefix/agent" remote --pair-os-user --prefix "$prefix" || fail 'Dormant pairing failed; installation retained, no service started.'
verify_install || fail 'Installation changed during pair; no activation.'
private_exact "$prefix/os-user-pair.json" 600 || fail 'Missing private dormant pair receipt.'
"$prefix/agent" remote --verify-os-user --prefix "$prefix" || fail 'Dormant grant verification failed; no service started.'
verify_install || fail 'Installation changed during grant verification; no activation.'
[ ! -e "$prefix/state" ] && [ ! -L "$prefix/state" ] || fail 'Unexpected active state; inspect manually.'
printf '%s\n' 'Dormant grant verification complete. No device connection, tool access or boot service was enabled.'
)
