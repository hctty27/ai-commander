#!/bin/sh
# Render only from a verified, signed per-platform release. Never run this template.
# The entire local operation is parsed before any mutation (including curl | sh).
(
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
version='@AIC_VERSION@'
agent_sha='@AIC_AGENT_SHA256@'
agent_size='@AIC_AGENT_SIZE@'
relay='@AIC_RELEASE_ORIGIN@'
fail() { printf '%s\n' "AI Commander uninstall stopped: $*" >&2; exit 1; }
say() { printf '%s\n' "$*"; }
[ "$#" = 0 ] || fail 'No unattended or override arguments are supported.'
case "$agent_sha" in ''|*[!0-9a-f]*) fail 'Unrendered or invalid signed image pin.';; esac
case "$agent_size" in ''|*[!0-9]*) fail 'Invalid signed image size.';; esac
[ "${#agent_sha}" = 64 ] && [ "$agent_size" -gt 0 ] && [ "$agent_size" -le 536870912 ] &&
    printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' ||
    fail 'This is not a rendered exact-version release uninstaller.'
case "$relay" in https://*) ;; *) fail 'Invalid release origin.';; esac
[ "$(uname -s):$(uname -m)" = Linux:x86_64 ] || fail 'Linux x86_64 only.'
uid=$(id -u); gid=$(id -g)
[ "$(id -ru):$(id -rg)" = "$uid:$gid" ] || fail 'Use the actual originally installed account.'
case "$uid:$gid" in 0:0) ;; 0:*|*:0) fail 'Mixed root identity.';; esac
home=$(getent passwd "$uid" | awk -F: -v u="$uid" 'NF==7 && $3==u {h=$6; n++} END {if(n!=1||h!~/^\//)exit 1;print h}') || fail 'Actual account home unavailable.'
canonical_dir() { (CDPATH= cd -- "$1" && pwd -P); }
[ "$home" != / ] && [ "$(canonical_dir "$home")" = "$home" ] || fail 'Unsafe account home.'
prefix="$home/.local/share/ai-commander"
parent="$home/.local/share"
agent="$prefix/agent"
launch="$prefix/launch.json"
pair="$prefix/os-user-pair.json"
cli="$home/.local/bin/ai-commander"
unit=/etc/systemd/system/ai-commander.service
name=ai-commander.service
case "$prefix" in *[!A-Za-z0-9/._\ -]*) fail 'Unsupported path; no changes.';; esac
absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
safe_ancestors() {
    walk=$1
    while :; do
        [ -d "$walk" ] && [ ! -L "$walk" ] &&
            [ "$(canonical_dir "$walk")" = "$walk" ] || return 1
        owner=$(stat -c %u "$walk") || return 1
        [ "$owner" = 0 ] || [ "$owner" = "$uid" ] || return 1
        permissions=$(stat -c %a "$walk") || return 1
        [ $((0$permissions & 022)) -eq 0 ] || return 1
        [ "$walk" != / ] || break
        walk=${walk%/*}; [ -n "$walk" ] || walk=/
    done
}
private_file() {
    [ -f "$1" ] && [ ! -L "$1" ] &&
        [ "$(stat -c '%u:%a:%h' "$1")" = "$uid:$2:1" ]
}
digest() { sha256sum "$1" | awk '{print $1}'; }
stamp() { stat -c '%d:%i:%u:%a:%h:%s:%y:%z' "$1"; }
prefix_id() { stat -c '%d:%i:%u:%a' "$prefix"; }
preflight() {
    safe_ancestors "$prefix" && [ "$(stat -c '%u:%a' "$prefix")" = "$uid:700" ] &&
        private_file "$agent" 700 && private_file "$launch" 600 &&
        [ "$(stat -c %s "$agent")" = "$agent_size" ] &&
        [ "$(digest "$agent")" = "$agent_sha" ] &&
        [ "$(stat -c %s "$launch")" -le 2097152 ] &&
        absent "$prefix/.upgrade.json" || return 1
    # Native status/logout independently validate the entire launch and its
    # exact local consent. Reject any different relay before invoking them.
    [ "$(grep -Fxc "  \"relay\": \"$relay/\"," "$launch")" = 1 ] &&
        [ "$(grep -Fxc "    \"relay_origin\": \"$relay\"" "$launch")" = 1 ] || return 1
    if ! absent "$pair"; then
        private_file "$pair" 600 && [ "$(stat -c %s "$pair")" -le 8192 ] || return 1
    fi
}
preflight || fail 'Unknown, altered or interrupted upgrade; use the exact signed release uninstaller.'
[ "$("$agent" version)" = "AI Commander $version" ] || fail 'Image version mismatch.'
original_prefix=$(prefix_id); original_launch=$(stamp "$launch")
original_image=$(stamp "$agent"); launch_sha=$(digest "$launch")
same_install() {
    preflight && [ "$(prefix_id)" = "$original_prefix" ] &&
      [ "$(stamp "$launch")" = "$original_launch" ] && [ "$(digest "$launch")" = "$launch_sha" ] &&
      [ "$(stamp "$agent")" = "$original_image" ]
}
expected_unit() {
cat <<EOF
[Unit]
Description=AI Commander independent device agent
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=$uid
Group=$gid
ExecStart="$prefix/agent" remote --resume-os-user --prefix "$prefix"
Restart=no
UMask=0077
NoNewPrivileges=true
KillMode=control-group
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
EOF
}
unit_exact() {
    [ -f "$unit" ] && [ ! -L "$unit" ] && [ "$(stat -c '%u:%g:%a:%h' "$unit")" = 0:0:644:1 ] &&
      expected_unit | cmp -s - "$unit" || return 1
    [ "$(systemctl show -p LoadState "$name")" = LoadState=loaded ] &&
      [ "$(systemctl show -p FragmentPath "$name")" = "FragmentPath=$unit" ] &&
      [ "$(systemctl show -p DropInPaths "$name")" = DropInPaths= ]
}
unit_absent() {
    absent "$unit" && [ "$(systemctl show -p LoadState "$name")" = LoadState=not-found ] &&
      [ "$(systemctl show -p FragmentPath "$name")" = FragmentPath= ] &&
      [ "$(systemctl show -p DropInPaths "$name")" = DropInPaths= ]
}
unit_kind() {
    if unit_exact; then printf '%s\n' installed
    elif unit_absent; then printf '%s\n' absent
    else return 1; fi
}
kind=$(unit_kind) || fail 'Existing service is unknown or has overrides; no changes.'
unit_stopped() {
    if unit_absent; then return 0; fi
    [ "$(systemctl show -p MainPID "$name")" = MainPID=0 ] || return 1
    case "$(systemctl show -p ActiveState "$name")" in ActiveState=inactive|ActiveState=failed) return 0;; *) return 1;; esac
}
cli_kind() {
    if absent "$cli"; then printf '%s\n' absent
    elif safe_ancestors "$home/.local/bin" && [ -L "$cli" ] &&
      [ "$(stat -c %u "$cli")" = "$uid" ] && [ "$(readlink "$cli")" = "$agent" ]; then
      printf '%s\n' installed
    else return 1; fi
}
launcher=$(cli_kind) || fail 'An unknown CLI occupies the launcher path; no changes.'
if [ "$launcher" = installed ]; then launcher_stamp=$(stat -c '%d:%i:%u:%y:%z' "$cli"); else launcher_stamp=; fi
same_launcher() {
    [ "$(cli_kind)" = "$launcher" ] || return 1
    [ "$launcher" = absent ] || [ "$(stat -c '%d:%i:%u:%y:%z' "$cli")" = "$launcher_stamp" ]
}
proc_stamp() { awk '{sub(/^.*\) /,""); print $20}' "/proc/$1/stat" 2>/dev/null; }
stop_idle_if_needed() {
    unit_exact || return 1
    if unit_stopped; then return 0; fi
    [ "$(systemctl show -p ActiveState "$name")" = ActiveState=active ] || return 1
    pid=$(systemctl show -p MainPID "$name") || return 1
    pid=${pid#MainPID=}
    case "$pid" in ''|0|*[!0-9]*) return 1;; esac
    [ "$(readlink -f "/proc/$pid/exe")" = "$agent" ] || return 1
    awk -v u="$uid" -v g="$gid" '
      /^Uid:/ {a=($2==u && $3==u && $4==u && $5==u)}
      /^Gid:/ {b=($2==g && $3==g && $4==g && $5==g)}
      END {exit !(a && b)}' "/proc/$pid/status" || return 1
    ticks=$(proc_stamp "$pid") || return 1
    [ -n "$ticks" ] && unit_exact &&
        [ "$(systemctl show -p MainPID "$name")" = "MainPID=$pid" ] &&
        [ "$(proc_stamp "$pid")" = "$ticks" ] || return 1
    ack=$(timeout --foreground --signal=TERM 8s "$agent" remote --stop-if-idle --prefix "$prefix" --pid "$pid" --start-ticks "$ticks") || return 1
    [ "$ack" = 'Verified local runtime idle stop accepted.' ] || return 1
    i=0
    while [ "$i" -lt 45 ]; do
        unit_exact || return 1
        if unit_stopped; then return 0; fi
        current=$(systemctl show -p MainPID "$name") || return 1
        case "$current" in
          MainPID=0) ;;
          "MainPID=$pid")
            current_ticks=$(proc_stamp "$pid" || :)
            [ -z "$current_ticks" ] || [ "$current_ticks" = "$ticks" ] || return 1;;
          *) return 1;;
        esac
        sleep 1; i=$((i+1))
    done
    return 1
}
status() {
    status_value=$("$agent" remote --status-os-user-pair --prefix "$prefix") || return 1
    case "$status_value" in
       'Verified OS-user pairing status: paired.') printf '%s\n' paired;;
       'Verified OS-user pairing status: revoked.') printf '%s\n' revoked;;
       'Verified OS-user pairing status: unpaired.') printf '%s\n' unpaired;;
       *) return 1;;
    esac
}
pair_snapshot() {
    if absent "$pair"; then printf '%s\n' absent; else private_file "$pair" 600 && printf '%s:%s\n' "$(stamp "$pair")" "$(digest "$pair")"; fi
}
before_status=$(status) || fail 'Cannot verify pairing; no changes.'
before_pair=$(pair_snapshot) || fail 'Cannot identify private pair receipt.'
if [ "$before_status" = unpaired ]; then absent "$pair" || fail 'Unpaired receipt inconsistency.'
else private_file "$pair" 600 || fail 'Paired receipt inconsistency.'; fi
say 'This local uninstall will revoke only this device, stop only an idle verified service,'
say 'remove its exact startup and launcher, and move the private installation (including binaries) into a private backup.'
say '此操作仅撤销当前设备授权、在空闲时停止服务、移除已验证自启与命令入口，并保留私有安装备份。'
printf 'Uninstall / 卸载? [y/N] ' >/dev/tty || fail 'Local terminal confirmation required.'
IFS= read -r answer </dev/tty || fail 'Local terminal confirmation required.'
case "$answer" in y|Y) ;; *) fail 'Cancelled; no changes.';; esac
same_install && same_launcher && [ "$(unit_kind)" = "$kind" ] && [ "$(status)" = "$before_status" ] && [ "$(pair_snapshot)" = "$before_pair" ] ||
    fail 'Installation or pairing changed since consent; no changes.'
if [ "$kind" = installed ]; then
    stop_idle_if_needed || fail 'Busy or not provably stopped. No revoke or startup removal; exit locally when idle and retry.'
fi
unit_stopped && same_install && same_launcher && [ "$(status)" = "$before_status" ] &&
    [ "$(pair_snapshot)" = "$before_pair" ] || fail 'Local runtime not stopped or installation/authorization changed.'
# Native logout takes its same-prefix runtime/pair lock, checks the exact
# local binding, and requires the relay's affirmative revocation receipt.
# Even an already-unpaired install calls logout to verify this lock.
logout=$("$agent" remote --logout-os-user --prefix "$prefix") || fail 'Revocation or native stopped-state lock failed. No startup or files removed.'
case "$logout" in
    'Verified OS-user device revocation and local unpair. Existing local consent retained.') ;;
    'Verified OS-user pairing status: unpaired.') [ "$before_status" = unpaired ] || fail 'Unexpected unpair response.';;
    *) fail 'Native logout did not prove revocation. No startup or files removed.';;
esac
[ "$(status)" = unpaired ] && absent "$pair" && same_install && same_launcher &&
    [ "$(unit_kind)" = "$kind" ] && unit_stopped || fail 'Revocation confirmed by native command but cleanup preflight changed; private installation retained.'
# The root-side removal independently recreates exact unit bytes and compares
# the live unit; never grant a new privilege or remove a customized service.
remove_unit() {
    if [ "$uid" = 0 ]; then "$@"; else sudo "$@"; fi
}
if [ "$kind" = installed ]; then
    remove_unit sh -c '
set -eu
u=$1; g=$2; p=$3; dest=/etc/systemd/system/ai-commander.service; service=ai-commander.service
case "$u:$g" in *[!0-9:]*) exit 1;; esac
[ "$(id -u)" = 0 ] || exit 1
case "$p" in *[!A-Za-z0-9/._\ -]*|[!/]* ) exit 1;; esac
expected() {
cat <<EOF
[Unit]
Description=AI Commander independent device agent
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=$u
Group=$g
ExecStart="$p/agent" remote --resume-os-user --prefix "$p"
Restart=no
UMask=0077
NoNewPrivileges=true
KillMode=control-group
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
EOF
}
verify() {
   [ -f "$dest" ] && [ ! -L "$dest" ] &&
     [ "$(stat -c "%u:%g:%a:%h" "$dest")" = 0:0:644:1 ] &&
     expected | cmp -s - "$dest" || return 1
   [ "$(systemctl show -p LoadState "$service")" = LoadState=loaded ] &&
     [ "$(systemctl show -p FragmentPath "$service")" = "FragmentPath=$dest" ] &&
     [ "$(systemctl show -p DropInPaths "$service")" = DropInPaths= ] &&
     [ "$(systemctl show -p MainPID "$service")" = MainPID=0 ] || return 1
   case "$(systemctl show -p ActiveState "$service")" in ActiveState=inactive|ActiveState=failed) return 0;; *) return 1;; esac
}
verify
identity=$(stat -c "%d:%i:%u:%g:%a:%h:%s:%y:%z" "$dest")
systemctl disable "$service"
verify
[ "$(stat -c "%d:%i:%u:%g:%a:%h:%s:%y:%z" "$dest")" = "$identity" ]
rm -- "$dest"
systemctl daemon-reload
' sh "$uid" "$gid" "$prefix" || fail 'Revocation completed but exact systemd removal failed; inspect service and retry. Private installation retained.'
fi
unit_absent && unit_stopped && same_install && same_launcher && [ "$(status)" = unpaired ] && absent "$pair" ||
    fail 'Revocation completed but cleanup is uncertain; private installation retained.'
if [ "$launcher" = installed ]; then
    same_launcher || fail 'Launcher changed; retained.'
    rm -- "$cli" || fail 'Exact launcher removal failed.'
fi
absent "$cli" && same_install || fail 'Launcher removal or installation recheck failed.'
archive=$(mktemp -d "$parent/.ai-commander.uninstalled.XXXXXXXX") || fail 'Private backup directory creation failed.'
[ "$(stat -c '%u:%a' "$archive")" = "$uid:700" ] && absent "$archive/installation" || fail 'Backup destination unsafe.'
# No recursive deletion. Preserve launch/preferences, revoked pair backup and
# exact agent image for inspection; no installed entry remains at prefix.
same_install && unit_absent && unit_stopped && absent "$pair" && [ "$(status)" = unpaired ] ||
    fail 'Pre-archive state changed; private installation retained.'
mv -T -- "$prefix" "$archive/installation" || fail 'Private installation archive failed; inspect and retry.'
absent "$prefix" && absent "$cli" && unit_absent &&
    absent "$archive/installation/os-user-pair.json" &&
    [ "$(stat -c '%d:%i:%u:%a' "$archive/installation")" = "$original_prefix" ] ||
    fail 'Archive moved but final startup/pair verification uncertain; inspect private backup and owner dashboard.'
say "Uninstalled / 已卸载。Private backup / 私有备份: $archive/installation"
say 'Device authorization ended, exact startup and installed entry removed. No other personal files deleted; backup contains the prior executable and configuration.'
)
