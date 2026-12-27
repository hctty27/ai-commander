#!/bin/sh
# FUTURE-only Linux multi-root bootstrap candidate. Not served by any relay.
# No future package has been approved here. Fail closed until operator pins
# an actual independently verified released v2 + CAS-capable artifact.
# The subshell is parsed in full before the direct curl | sh entry point runs.
(
set -eu
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
[ "$(id -u)" != 0 ] && [ "$(id -g)" != 0 ] || fail 'Use a dedicated non-root account (not sudo).'
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || fail 'This installer supports Linux x86_64 only.'
for cmd in curl tar sha256sum mktemp sort awk cmp stat grep; do command -v "$cmd" >/dev/null 2>&1 || fail "Missing required command: $cmd"; done

# Deliberately unapproved placeholders. These static assignments are replaced
# together only by a release operator after verifying the actual published
# archive, inner executable, v2 installed-policy behavior and native CAS.
# No environment/CLI/latest lookup can supply these trust decisions.
version=UNAPPROVED
archive_sha=UNAPPROVED
agent_sha=UNAPPROVED
cas=0
native_scope=0
history='v0.1.0-preview.1 aa7c1f9b8a454b6f2ce2855116dc0deb18bad4abd9e8eaa450aa33a9adb2d74a'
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
# Nothing is downloaded or modified while the future package is unapproved.
[ "$native_scope" = 2 ] && [ "$cas" = 1 ] || fail 'Future multi-root release is not approved; use the currently published installer.'
[ "$(release_cmp "$version" v0.1.0-preview.1)" = 1 ] || fail 'A newer explicitly approved native-v2 release is required.'
case "$archive_sha" in *[!0-9a-f]*) fail 'Future release package checksum is not approved.';; esac
case "$agent_sha" in *[!0-9a-f]*) fail 'Future agent checksum is not approved.';; esac
[ "${#archive_sha}" = 64 ] && [ "${#agent_sha}" = 64 ] || fail 'Future package checksum pins are missing.'
[ "$archive_sha" != 76538f53e72d2ae8605c1aaf14ff34b7e9daed02bca2e90c88e636479397adc9 ] &&
[ "$agent_sha" != aa7c1f9b8a454b6f2ce2855116dc0deb18bad4abd9e8eaa450aa33a9adb2d74a ] || fail 'Preview.1 cannot enable the future multi-root installer.'
# Keep the canonical path's exact bytes through command substitution. The
# sentinel prevents loss of trailing newlines before rejecting all control
# characters, including in a symlink's resolved destination.
canonical_directory() {
    raw=$(CDPATH= cd -- "$1" && pwd -P && printf '.') || return 1
    raw=${raw%.}
    nl='
'
    case "$raw" in *"$nl") raw=${raw%"$nl"};; *) return 1;; esac
    if printf '%s' "$raw" | LC_ALL=C grep -q '[[:cntrl:]]'; then return 1; fi
    printf '%s\n' "$raw"
}
case "${HOME-}" in /*) ;; *) fail 'HOME must be an absolute directory.';; esac
home=$(canonical_directory "$HOME") || fail 'Invalid HOME directory.'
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
    if [ "$install_only" = 0 ] && [ "$custom_root" = 0 ]; then
        printf '\nChoose a primary existing absolute directory the device may access.\nEach selected directory must be separate from private installation/state and other selected directories; the filesystem root is not allowed.\nPrimary authorized directory: ' >/dev/tty || fail 'A local terminal is required.'
        IFS= read -r root </dev/tty || fail 'No authorized directory selected.'
        custom_root=1
    fi
    case "$root" in /*) ;; *) fail 'The authorized root must be absolute.';; esac
    if printf '%s' "$root" | LC_ALL=C grep -q '[[:cntrl:]]'; then fail 'Control characters in authorized root.'; fi
    if [ "$custom_root" = 1 ]; then
        root=$(canonical_directory "$root") || fail 'Custom root must exist with a valid canonical path.'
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
pair_pid=
pair_stamp=
boot_receipt=
boot_done=0
proc_stamp() {
    # /proc field 22 after removing PID and parenthesized comm.
    awk '{sub(/^.*\) /,""); print $20}' "/proc/$1/stat" 2>/dev/null
}
owned_pair_alive() {
    [ -n "$pair_pid" ] && [ -n "$pair_stamp" ] &&
        [ "$(proc_stamp "$pair_pid")" = "$pair_stamp" ]
}
stop_owned_pair() {
    [ -n "$pair_pid" ] || return 0
    if owned_pair_alive; then kill -TERM "$pair_pid" 2>/dev/null || :; fi
    # Only this installer's own child, never a previously running device.
    n=0
    while owned_pair_alive && [ "$n" -lt 15 ]; do
        sleep 1
        n=$((n+1))
    done
    if owned_pair_alive; then
        kill -KILL "$pair_pid" 2>/dev/null || :
    fi
    rc=0; wait "$pair_pid" || rc=$?
    pair_pid=
    pair_stamp=
    return "$rc"
}
cleanup() {
    stop_owned_pair || :
    if [ -n "$boot_receipt" ] && [ "$boot_done" = 0 ] && command -v rollback_new_unit >/dev/null 2>&1; then
        rollback_new_unit || printf '%s\n' 'Boot registration was interrupted; review systemctl status ai-commander.service and the newly created unit before manually stopping/disabling/removing it.' >&2
    fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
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
# A same approved v2 artifact can be identified without taking the live
# device state lock. Accept only the exact protected, bounded native launch
# receipt shape; this does NOT validate current live capability authority.
# Unknown or noncanonical same-release receipts fail closed; no native
# service is called on that uncertain receipt.
verified_same_receipt() {
    receipt="$prefix/launch.json"
    [ -d "$prefix" ] && [ ! -L "$prefix" ] &&
    [ -d "$prefix/state" ] && [ ! -L "$prefix/state" ] &&
    [ -f "$prefix/agent" ] && [ ! -L "$prefix/agent" ] &&
    [ -f "$receipt" ] && [ ! -L "$receipt" ] || return 1
    uid=$(id -u) || return 1
    [ "$(stat -c '%u:%a' -- "$prefix")" = "$uid:700" ] &&
    [ "$(stat -c '%u:%a' -- "$prefix/state")" = "$uid:700" ] &&
    [ "$(stat -c '%u:%a:%h' -- "$prefix/agent")" = "$uid:700:1" ] &&
    [ "$(stat -c '%u:%a:%h' -- "$receipt")" = "$uid:600:1" ] || return 1
    [ ! -e "$prefix/.upgrade.json" ] && [ ! -L "$prefix/.upgrade.json" ] || return 1
    size=$(stat -c '%s' -- "$receipt") || return 1
    [ "$size" -gt 0 ] && [ "$size" -le 2097152 ] || return 1
    metadata=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$receipt") || return 1
    binary_identity=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$prefix/agent") || return 1
    # No credential, history, preferences or state lock is opened. A bounded
    # private copy prevents parsing a file that grows beyond native limits.
    head -c 2097153 -- "$receipt" >"$tmp/launch.receipt" || return 1
    bytes=$(wc -c <"$tmp/launch.receipt" | awk '{print $1}') || return 1
    [ "$bytes" = "$size" ] || return 1
    command -v iconv >/dev/null 2>&1 || return 1
    iconv -f UTF-8 -t UTF-8 "$tmp/launch.receipt" >/dev/null 2>&1 || return 1
    clean=$(tr -d '\000' <"$tmp/launch.receipt" | wc -c | awk '{print $1}') || return 1
    [ "$clean" = "$size" ] || return 1
    receipt_version=$(LC_ALL=C AIC_RECEIPT_PREFIX="$prefix" AIC_RECEIPT_HASH="$digest" awk '
        function bad() { failed=1; exit 1 }
        # Parse a JSON string lexically and decode its canonical escapes.
        # Non-command values may not contain encoded or literal controls.
        function jstring(s,kind,    i,n,c,e,h,k,v) {
            decoded=""
            n=length(s)
            if(n<2 || substr(s,1,1)!="\"" || substr(s,n,1)!="\"") return 0
            for(i=2;i<n;i++) {
                c=substr(s,i,1)
                if(c=="\"" || c ~ /[[:cntrl:]]/) return 0
                if(c=="\\") {
                    if(++i>=n) return 0
                    e=substr(s,i,1)
                    if(e=="\"" || e=="\\") c=e
                    else {
                        if(kind!="command") return 0
                        if(e=="b") c=sprintf("%c",8)
                        else if(e=="f") c=sprintf("%c",12)
                        else if(e=="n") c="\n"
                        else if(e=="r") c="\r"
                        else if(e=="t") c="\t"
                        else if(e=="u") {
                            if(i+4>=n) return 0
                            h=substr(s,i+1,4)
                            if(h !~ /^00[01][0-9a-f]$/) return 0
                            v=0
                            for(k=1;k<=4;k++) v=16*v+index("0123456789abcdef",substr(h,k,1))-1
                            if(v==0 || v>31) return 0
                            c=sprintf("%c",v); i+=4
                        } else return 0
                    }
                }
                decoded=decoded c
            }
            # LC_ALL=C gives byte-stable matching but classifies only ASCII
            # controls. Native path/name validation also rejects Unicode C1
            # U+0080..U+009F; in valid UTF-8 these are C2 80..9F.
            if(kind!="command" && decoded ~ /\302[\200-\237]/) return 0
            return length(decoded)>0
        }
        function val(indent,key,comma,    p,s) {
            p=indent "\"" key "\": "
            if(index($0,p)!=1) bad()
            s=substr($0,length(p)+1)
            if(comma) {
                if(substr(s,length(s),1)!=",") bad()
                s=substr(s,1,length(s)-1)
            }
            return s
        }
        function overlap(a,b) {
            return a==b || index(a,b"/")==1 || index(b,a"/")==1
        }
        function record_root(path,    i) {
            if(substr(path,1,1)!="/" || path=="/" || substr(path,length(path),1)=="/" ||
               path ~ /\/\/|\/\.\.?($|\/)/ || overlap(path,ENVIRON["AIC_RECEIPT_PREFIX"])) bad()
            for(i=1;i<=root_count;i++) if(overlap(path,roots[i])) bad()
            roots[++root_count]=path
            if(root_count>32) bad()
        }
        function command_line(kind,    s,last) {
            if(substr($0,1,4)!="    ") bad()
            s=substr($0,5)
            last=substr(s,length(s),1)!=","
            if(!last) s=substr(s,1,length(s)-1)
            if(!jstring(s,"command") || length(decoded)>8192 || ++command_count>128) bad()
            if(kind=="direct") direct[decoded]=1
            else {
                if((decoded in direct) || (decoded in reviewed)) bad()
                reviewed[decoded]=1
            }
            return last
        }
        BEGIN { phase="opening" }
        {
            if(phase=="opening") {
                if($0!="{") bad()
                phase="version"
            } else if(phase=="version") {
                if($0=="  \"version\": 1,") version=1
                else if($0=="  \"version\": 2,") version=2
                else bad()
                phase="relay"
            } else if(phase=="relay") {
                if(!jstring(val("  ","relay",1),"relay")) bad()
                relay=decoded
                if(relay !~ /^https:\/\/[a-z0-9.-]+(:[0-9]+)?\/$/ &&
                   relay !~ /^http:\/\/127\.0\.0\.1(:[0-9]+)?\/$/) bad()
                phase="root"
            } else if(phase=="root") {
                if(!jstring(val("  ","root",1),"path")) bad()
                record_root(decoded)
                phase="name"
            } else if(phase=="name") {
                if(!jstring(val("  ","name",1),"name") || length(decoded)>128 || decoded ~ /^[[:space:]]+$/) bad()
                phase="hash"
            } else if(phase=="hash") {
                if($0!="  \"sha256\": \"" ENVIRON["AIC_RECEIPT_HASH"] "\",") bad()
                phase="write"
            } else if(phase=="write") {
                if($0!="  \"allow_write\": true," && $0!="  \"allow_write\": false,") bad()
                phase="https"
            } else if(phase=="https") {
                if($0!="  \"allow_remote_https\": true," && $0!="  \"allow_remote_https\": false,") bad()
                if($0=="  \"allow_remote_https\": false," && relay !~ /^https?:\/\/127\.0\.0\.1(:[0-9]+)?\/$/) bad()
                phase="commands"
            } else if(phase=="commands") {
                if($0=="  \"commands\": [],") phase="review_or_roots"
                else if($0=="  \"commands\": []" && version==1) phase="closing"
                else if($0=="  \"commands\": [") phase="command_item"
                else bad()
            } else if(phase=="command_item") {
                if(command_line("direct")) phase="command_end"
            } else if(phase=="command_end") {
                if($0=="  ],") phase="review_or_roots"
                else if($0=="  ]" && version==1) phase="closing"
                else bad()
            } else if(phase=="review_or_roots") {
                if($0=="  \"review_commands\": [") phase="review_item"
                else if($0=="  \"additional_roots\": [" && version==2) phase="root_open"
                else bad()
            } else if(phase=="review_item") {
                if(command_line("review")) phase="review_end"
            } else if(phase=="review_end") {
                if($0=="  ]," && version==2) phase="extra"
                else if($0=="  ]" && version==1) phase="closing"
                else bad()
            } else if(phase=="extra") {
                if($0!="  \"additional_roots\": [") bad()
                phase="root_open"
            } else if(phase=="root_open") {
                if($0!="    {") bad()
                phase="extra_path"
            } else if(phase=="extra_path") {
                if(!jstring(val("      ","path",1),"path")) bad()
                record_root(decoded)
                phase="extra_write"
            } else if(phase=="extra_write") {
                if($0!="      \"writable\": true" && $0!="      \"writable\": false") bad()
                phase="root_close"
            } else if(phase=="root_close") {
                if($0=="    },") phase="root_open"
                else if($0=="    }") phase="roots_end"
                else bad()
            } else if(phase=="roots_end") {
                if($0!="  ]") bad()
                phase="closing"
            } else if(phase=="closing") {
                if($0!="}") bad()
                phase="done"
            } else bad()
        }
        END {
            if(failed || phase!="done" || (version==1 && root_count!=1) || (version==2 && (root_count<2 || root_count>32))) exit 1
            print version
        }
    ' "$tmp/launch.receipt") || return 1
    # Detect changes observed during validation without mutating local files.
    # Live capability/state authority still belongs to the native locked path.
    [ ! -L "$receipt" ] &&
    [ "$(stat -c '%u:%a' -- "$prefix")" = "$uid:700" ] &&
    [ "$(stat -c '%u:%a' -- "$prefix/state")" = "$uid:700" ] &&
    [ "$(stat -c '%u:%a:%h' -- "$prefix/agent")" = "$uid:700:1" ] &&
    [ "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$receipt")" = "$metadata" ] &&
    cmp -s "$receipt" "$tmp/launch.receipt" &&
    [ "$(installed_hash)" = "$digest" ] &&
    [ ! -L "$receipt" ] && [ ! -L "$prefix/agent" ] &&
    [ "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$receipt")" = "$metadata" ] &&
    [ "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' -- "$prefix/agent")" = "$binary_identity" ] &&
    [ ! -e "$prefix/.upgrade.json" ] && [ ! -L "$prefix/.upgrade.json" ] || return 1
    printf '%s\n' "$receipt_version"
}
target="$tmp/target"
digest=$(fetch_release "$version" "$archive_sha" "$target") || fail 'Approved package could not be verified.'
[ "$digest" = "$agent_sha" ] || fail 'Approved executable pin does not match the verified package manifest.'
# The exact trusted package must also expose the reviewed native v2 and CAS
# interfaces. Help text is a sanity check, not the publisher/trust decision.
capabilities=$("$target/agent" --help) || fail 'Approved executable could not report its supported options.'
case "$capabilities" in *--allow-root-read*) ;; *) fail 'Approved executable lacks native additional read roots.';; esac
case "$capabilities" in *--allow-root-write*) ;; *) fail 'Approved executable lacks native additional write roots.';; esac
case "$capabilities" in *--from-sha256*) ;; *) fail 'Approved executable lacks guarded stopped upgrade.';; esac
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
        if [ "$relation" = 0 ]; then
            receipt_kind=$(verified_same_receipt) || fail 'Approved executable matches, but private launch receipt could not be independently verified. No changes made; live authorization not revalidated.'
            if [ "$receipt_kind" = 2 ]; then
                printf '%s\n' "Approved executable already matches: $version. No changes made. Live authorization not revalidated."
                exit 0
            fi
            [ "$receipt_kind" = 1 ] || fail 'Unknown same-release receipt version; no changes.'
        fi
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
# Existing installs returned above; fresh setup prompts never modify their
# root, permissions, pairing, or service state. Install-only is the explicit
# advanced read-only local staging mode retained for existing tooling.
set -- install --prefix "$prefix" --sha256 "$digest" --relay "$relay" --root "$root" --name "$name"
[ "$remote_https" = 0 ] || set -- "$@" --allow-remote-https
access=read-only
commands=0
secondary_count=0
# The temporary ledger stores canonical paths one per line. Control characters
# are rejected, so no delimiter is ambiguous; every CLI argument is appended
# separately and quoted without eval or shell re-parsing.
selected_roots="$tmp/selected-roots"
secondary_summary="$tmp/secondary-roots-summary"
printf '%s\n' "$root" >"$selected_roots"
: >"$secondary_summary"
paths_overlap() {
    case "$1/" in "$2/"*) return 0;; esac
    case "$2/" in "$1/"*) return 0;; esac
    return 1
}
if [ "$install_only" = 0 ]; then
    printf '\nRead-only or read-write access inside your selected directory? Type read-only or read-write: ' >/dev/tty
    IFS= read -r access </dev/tty || fail 'No access mode selected.'
    case "$access" in read-only) ;; read-write) set -- "$@" --allow-write;; *) fail 'Invalid access mode.';; esac
    printf '\nOptional additional directories, each with its own read/write permission.\nThey must be existing, separate (not nested or duplicated), non-filesystem-root paths.\nPress Enter on an empty path to finish.\n' >/dev/tty
    while [ "$secondary_count" -lt 31 ]; do
        printf 'Additional authorized directory (empty to finish): ' >/dev/tty
        IFS= read -r secondary </dev/tty || fail 'No additional-root confirmation received; nothing installed.'
        [ -n "$secondary" ] || break
        case "$secondary" in /*) ;; *) fail 'Additional root must be an absolute directory.';; esac
        if printf '%s' "$secondary" | LC_ALL=C grep -q '[[:cntrl:]]'; then fail 'Control characters in additional root.'; fi
        secondary=$(canonical_directory "$secondary") || fail 'Additional root must exist with a valid canonical path.'
        [ "$secondary" != / ] && [ -d "$secondary" ] || fail 'Additional root must be an existing non-filesystem-root directory.'
        if paths_overlap "$secondary" "$prefix"; then fail 'Additional root overlaps private installation/state.'; fi
        while IFS= read -r already; do
            if paths_overlap "$secondary" "$already"; then fail 'Additional root overlaps another authorized directory.'; fi
        done <"$selected_roots"
        printf 'Canonical additional directory: %s\nType read-only or read-write: ' "$secondary" >/dev/tty
        IFS= read -r secondary_access </dev/tty || fail 'No additional-root access mode selected.'
        case "$secondary_access" in
            read-only) set -- "$@" --allow-root-read "$secondary";;
            read-write) set -- "$@" --allow-root-write "$secondary";;
            *) fail 'Invalid additional-root access mode.';;
        esac
        printf '%s\n' "$secondary" >>"$selected_roots"
        printf '  %s: %s\n' "$secondary_access" "$secondary" >>"$secondary_summary"
        secondary_count=$((secondary_count+1))
    done
    [ "$secondary_count" -lt 31 ] || printf '%s\n' 'Additional directory limit reached (31; 32 including primary).' >/dev/tty
    printf '\nOptional exact shell commands. Commands run with your ordinary OS account, not root and are not constrained to the selected file directory.\nEnter only commands you reviewed and intend to authorize. No wildcard permission. Press Enter on an empty line to finish.\n' >/dev/tty
    while :; do
        printf 'Exact allowed command (empty to finish): ' >/dev/tty
        IFS= read -r command_text </dev/tty || fail 'No command confirmation received.'
        [ -n "$command_text" ] || break
        [ "${#command_text}" -le 8192 ] && [ "$commands" -lt 128 ] || fail 'Command limit exceeded.'
        if printf '%s' "$command_text" | LC_ALL=C grep -q '[[:cntrl:]]'; then fail 'Control characters in command.'; fi
        set -- "$@" --allow-command "$command_text"
        commands=$((commands+1))
    done
fi
printf '\nAI Commander %s\nRelay: %s\nDevice: %s\nInstall: %s\nPrimary authorized directory (%s): %s\nAdditional authorized directories: %s\n' "$version" "$relay" "$name" "$prefix" "$access" "$root" "$secondary_count" >/dev/tty
cat "$secondary_summary" >/dev/tty
printf 'Exact locally allowed shell commands: %s\n' "$commands" >/dev/tty
# Print only entries the local operator just entered, never credentials.
show_next=0
skip_next=0
for arg in "$@"; do
    if [ "$show_next" = 1 ]; then
        printf '  %s\n' "$arg" >/dev/tty
        show_next=0
    elif [ "$skip_next" = 1 ]; then
        skip_next=0
    else
        case "$arg" in
            --allow-command) show_next=1;;
            --prefix|--sha256|--relay|--root|--name|--allow-root-read|--allow-root-write) skip_next=1;;
        esac
    fi
done
if [ "$install_only" = 0 ]; then
    for command_name in systemctl sudo journalctl grep sed wc date sleep; do
        command -v "$command_name" >/dev/null 2>&1 || fail "Boot service setup requires $command_name; use --install-only for manual setup instead."
    done
    # Never adopt or replace an existing service, including a vendor unit.
    load=$(systemctl show -p LoadState ai-commander.service 2>/dev/null) || :
    [ "$load" = LoadState=not-found ] || fail 'Systemd unavailable or ai-commander.service already exists; no changes.'
    printf 'After you pair this device, the installer will show the exact boot unit and ask separately before administrator approval. The agent will run as your normal, non-root account.\n' >/dev/tty
else
    printf 'Explicit install-only mode: no pairing, service, or automatic startup.\n' >/dev/tty
fi
printf 'Type install to confirm: ' >/dev/tty || fail 'A local terminal is required.'
IFS= read -r answer </dev/tty || fail 'No confirmation received.'
[ "$answer" = install ] || fail 'Cancelled; nothing installed.'
[ ! -e "$prefix" ] && [ ! -L "$prefix" ] || fail 'Installation already exists.'
for dir in "$home/.local" "$home/.local/share"; do
    if [ ! -e "$dir" ] && [ ! -L "$dir" ]; then mkdir -m 700 -- "$dir"; fi
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(CDPATH= cd -- "$dir" && pwd -P)" = "$dir" ] || fail "Unsafe install parent: $dir"
done
if [ "$custom_root" = 0 ] && [ ! -e "$root" ] && [ ! -L "$root" ]; then mkdir -m 700 -- "$root"; fi
[ -d "$root" ] && [ ! -L "$root" ] && [ "$(CDPATH= cd -- "$root" && pwd -P)" = "$root" ] || fail 'Unsafe authorized root.'
"$target/agent" "$@" || fail 'Native installation failed.'
printf '\nInstalled verified agent at %s/agent\n' "$prefix"
[ "$install_only" = 0 ] || exit 0

# Pair only the new, locally approved device. Display its actual pairing code
# and wait for "Device ready"; all traffic stays bound to the selected relay.
printf '%s\n' 'Verify this new device in the authenticated dashboard. Waiting for pairing.'
pair_log="$tmp/pairing.log"
: >"$pair_log"
"$prefix/agent" remote >"$pair_log" 2>&1 &
pair_pid=$!
pair_stamp=$(proc_stamp "$pair_pid") || fail 'The newly launched agent exited too early.'
[ -n "$pair_stamp" ] || fail 'Could not identify the newly launched agent.'
seen=0
deadline=$(($(date +%s)+300))
while :; do
    lines=$(wc -l <"$pair_log" | awk '{print $1}')
    if [ "$lines" -gt "$seen" ]; then
        sed -n "$((seen+1)),${lines}p" "$pair_log"
        seen=$lines
    fi
    if grep -q '^Device ready' "$pair_log"; then break; fi
    owned_pair_alive || fail 'The new agent stopped before pairing completed. Installed configuration was retained; no service was created.'
    [ "$(date +%s)" -lt "$deadline" ] || fail 'Pairing timed out; no service was created. The private installed configuration is retained.'
    sleep 1
done
stop_owned_pair || fail 'The new foreground agent did not shut down normally; no service was created.'
printf '%s\n' 'Pairing complete; preparing a resume-only boot service.'

# The native generator independently checks private installed policy, exact
# binary and saved paired state while stopped. It never writes a system unit.
stage="$tmp/ai-commander.service"
"$prefix/agent" service --system --prefix "$prefix" >"$stage" || fail 'Could not prepare trusted boot unit; paired installation retained.'
cat "$stage" >/dev/tty
printf '\nInstall this exact visible systemd unit, enable boot startup and start the paired device? You may need your local administrator password. Type boot to confirm: ' >/dev/tty
IFS= read -r answer </dev/tty || fail 'No boot confirmation received; paired installation retained, no service created.'
[ "$answer" = boot ] || fail 'Boot setup cancelled; paired installation retained, no service created.'
load=$(systemctl show -p LoadState ai-commander.service 2>/dev/null) || :
[ "$load" = LoadState=not-found ] || fail 'Service appeared before registration; no existing service was modified.'
uid=$(id -u); gid=$(id -g)
# Root does not trust or blindly copy user-controlled unit text. It generates
# the fixed, ordinary-UID resume-only unit itself, checks against native
# generation and publishes only to the fixed systemd destination, no-clobber.
boot_receipt=$(sudo sh -c '
    set -eu
    umask 077
    p=$1; u=$2; g=$3
    case "$u:$g" in *[!0-9:]*) exit 1;; esac
    [ -n "$u" ] && [ -n "$g" ] && [ "$u" != 0 ] && [ "$g" != 0 ] && [ "$u" = "${SUDO_UID-}" ] && [ "$g" = "${SUDO_GID-}" ] || exit 1
    case "$p" in /*) ;; *) exit 1;; esac
    case "$p" in *[!A-Za-z0-9/._\ -]*) exit 1;; esac
    d=/etc/systemd/system
    dest="$d/ai-commander.service"
    test ! -e "$dest" && test ! -L "$dest" || exit 1
    temp=$(mktemp "$d/.ai-commander-unit.XXXXXXXX")
    trap '"'"'rm -f -- "$temp"'"'"' EXIT
    cat >"$temp" <<EOF
[Unit]
Description=AI Commander independent device agent
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=$u
Group=$g
ExecStart="$p/agent" remote --resume-only --prefix "$p"
Restart=no
UMask=0077
NoNewPrivileges=true
KillMode=control-group
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
EOF
    cmp -s "$temp" -
    chown root:root "$temp"
    chmod 0644 "$temp"
    ln -T -- "$temp" "$dest"
    [ "$(stat -c "%u:%g:%a" -- "$dest")" = 0:0:644 ]
    stat -c "%d:%i:%u:%g:%a" -- "$dest"
' sh "$prefix" "$uid" "$gid" <"$stage") || fail 'Administrator registration was refused or failed; paired installation retained.'
# A receipt binds cleanup to the exact root-owned unit we just created.
# The ordinary account cannot change systemd unit ownership or contents.
# Never stop/remove an unrelated service or one with unexpected drop-ins.
unit_dest=/etc/systemd/system/ai-commander.service
verify_new_unit() {
    current=$(sudo stat -c '%d:%i:%u:%g:%a:%h' -- "$unit_dest") || return 1
    [ "$current" = "$boot_receipt:1" ] || return 1
    sudo cmp -s "$stage" "$unit_dest" || return 1
    fragment=$(systemctl show -p FragmentPath ai-commander.service) || return 1
    dropins=$(systemctl show -p DropInPaths ai-commander.service) || return 1
    [ "$fragment" = "FragmentPath=$unit_dest" ] && [ "$dropins" = DropInPaths= ]
}
rollback_new_unit() {
    verify_new_unit || return 1
    sudo systemctl stop ai-commander.service || return 1
    sudo systemctl disable ai-commander.service || return 1
    # Re-check after stop/disable, then verify exact inode, owner, mode,
    # link count and bytes inside root's fixed-path cleanup helper.
    verify_new_unit || return 1
    sudo sh -c '
        set -eu
        d=/etc/systemd/system/ai-commander.service
        test ! -L "$d" && test -f "$d" || exit 1
        [ "$(stat -c "%d:%i:%u:%g:%a:%h" -- "$d")" = "$1:1" ]
        cmp -s "$d" -
        rm -- "$d"
    ' sh "$boot_receipt" <"$stage" || return 1
    boot_receipt=
    sudo systemctl daemon-reload || {
        printf '%s\n' 'New unit file was removed, but systemd reload failed; run sudo systemctl daemon-reload.' >&2
        return 1
    }
    printf '%s\n' 'Only the newly registered boot unit was removed; the paired local installation remains.' >&2
}
post_failure() {
    error=$1
    if rollback_new_unit; then
        fail "$error Boot registration was rolled back; the paired installation remains."
    fi
    # Avoid repeated cleanup after a refusal or unexpected change.
    boot_done=1
    fail "$error Could not safely finish rollback. Review: sudo systemctl status ai-commander.service; if it is the newly created exact unit, stop/disable it and remove it before running sudo systemctl daemon-reload. Paired installation retained."
}
case "$boot_receipt" in ''|*[!0-9:]*) fail 'Could not verify new unit receipt; inspect the newly created unit before enabling it.';; esac
sudo cmp -s "$stage" "$unit_dest" || post_failure 'Unit comparison failed; service not enabled.'
sudo systemctl daemon-reload || post_failure 'Systemd reload failed; service not enabled.'
verify_new_unit || post_failure 'Unexpected effective service or overrides; service not enabled.'
sudo systemctl enable ai-commander.service || post_failure 'Service enable failed.'
sudo systemctl start ai-commander.service || post_failure 'Service start failed.'
systemctl is-enabled --quiet ai-commander.service || post_failure 'Could not verify boot enablement.'
deadline=$(($(date +%s)+60))
while :; do
    systemctl is-active --quiet ai-commander.service || post_failure 'Service stopped before device was ready.'
    main=$(systemctl show -p MainPID ai-commander.service)
    main=${main#MainPID=}
    case "$main" in ''|0|*[!0-9]*) post_failure 'Could not verify service process.';; esac
    if ! awk -v u="$uid" -v g="$gid" '
        /^Uid:/ {uid=($2==u && $3==u && $4==u && $5==u)}
        /^Gid:/ {gid=($2==g && $3==g && $4==g && $5==g)}
        END {exit !(uid && gid)}
    ' "/proc/$main/status"; then
        post_failure 'Service process identity could not be verified as your ordinary user.'
    fi
    if sudo journalctl --no-pager -o cat -n 100 _SYSTEMD_UNIT=ai-commander.service "_PID=$main" | grep -q '^Device ready'; then
        boot_done=1
        printf '%s\n' 'AI Commander paired, running in the background, and enabled for systemd boot startup.'
        printf '%s\n' 'The service runs as your ordinary user. Stop it with: sudo systemctl stop ai-commander.service'
        exit 0
    fi
    [ "$(date +%s)" -lt "$deadline" ] || post_failure 'Service is active but relay readiness could not be verified.'
    sleep 1
done
)
