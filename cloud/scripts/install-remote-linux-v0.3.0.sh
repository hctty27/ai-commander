#!/bin/sh
# AI Commander v0.3.0 Linux account lifecycle and installed CLI update installer.
# This entire subshell is parsed before curl | sh can mutate local state.
(
set -eu
umask 077
fail() {
    if [ "${chinese:-0}" = 1 ]; then
        case "$*" in
          'Cancelled; no installed state.'|'Cancelled; no installed state or service changes.'|'Cancelled; existing local pairing retained.')
            printf '%s\n' '已取消；未更改现有安装、配对或服务。' >&2 ;;
          'Local terminal required.'|'No local confirmation.') printf '%s\n' '需要本地终端中的明确确认，操作已取消。' >&2 ;;
          'Package download failed.') printf '%s\n' '安装包下载失败，未更改现有安装。' >&2 ;;
          'Package checksum mismatch.'|'Inner checksum mismatch.') printf '%s\n' '安装包校验失败，未执行该安装包。' >&2 ;;
          'Future Linux account lifecycle is not approved.') printf '%s\n' '此安装版本尚未验证，不执行安装。' >&2 ;;
          'Pairing status unavailable or unverified. No credentials were removed and no pairing was attempted.')
            printf '%s\n' '无法确认配对状态，未删除凭据或重新配对。' >&2 ;;
          *) printf '操作未完成：%s\n' "$*" >&2 ;;
        esac
    else
        printf '%s\n' "$*" >&2
    fi
    exit 1
}
caller_path=${PATH-}
caller_language=${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}
locale_override=${AIC_INSTALL_LOCALE-}
case "$locale_override" in ''|zh|en) :;; *) fail 'Unsupported installer language.';; esac
if [ -n "$locale_override" ]; then
    installer_locale=$locale_override
else
    case "$caller_language" in zh*|ZH*) installer_locale=zh;; *) installer_locale=en;; esac
fi
case "$installer_locale" in zh) chinese=1;; *) chinese=0;; esac
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
uid=$(id -u); gid=$(id -g)
[ "$(id -ru):$(id -rg)" = "$uid:$gid" ] || fail 'Install with the actual current account (not a changed effective identity).'
case "$uid:$gid" in
  0:0) access_mode=linux-root; receipt_version=4; consent_flag=--confirm-linux-root-access
       scope_notice='ROOT account (UID 0): files and permitted terminal commands run as root, with machine-wide privileges. Only continue on a machine you administer.' ;;
  0:*|*:0) fail 'Mixed root UID/GID is not an installation account.' ;;
  *) access_mode=os-user; receipt_version=3; consent_flag=--confirm-os-user-access
     scope_notice='Files and ordinary terminal commands available to this OS account.' ;;
esac
admin() {
    if [ "$uid" = 0 ]; then (unset SUDO_UID SUDO_GID; "$@"); else sudo "$@"; fi
}
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || fail 'Linux x86_64 only.'
for cmd in curl tar sha256sum mktemp sort awk cmp stat grep iconv; do command -v "$cmd" >/dev/null 2>&1 || fail "Missing required command: $cmd"; done
# Static release-operator trust values for the exact v0.3.0 package.
version=v0.3.0
archive_sha=b32b5a503386c0c11e1004a81a74f5e31106d356a44a642396e88bf5ddf20040
agent_sha=5df29d17b13633af1fce6412f0d661dfda7482d2673e3489f6fa2d2632fe7bcb
native_scope=4
native_activation=1
native_background=1
native_linux_root=1
native_pair_repair=1
native_os_user_upgrade=1
native_cli_update=1
# No dynamic latest-version lookup or unverified package fallback.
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

[ "$native_scope" = 4 ] && [ "$native_activation" = 1 ] && [ "$native_background" = 1 ] && [ "$native_linux_root" = 1 ] && [ "$native_pair_repair" = 1 ] && [ "$native_os_user_upgrade" = 1 ] && [ "$native_cli_update" = 1 ] || fail 'Future Linux account lifecycle is not approved.'
[ "$(release_cmp "$version" v0.2.3)" = 1 ] || fail 'A newer explicitly approved Linux CLI update package is required.'
case "$archive_sha" in *[!0-9a-f]*) fail 'Invalid archive pin.';; esac
case "$agent_sha" in *[!0-9a-f]*) fail 'Invalid executable pin.';; esac
[ "${#archive_sha}" = 64 ] && [ "${#agent_sha}" = 64 ] || fail 'Missing package pins.'
[ "$archive_sha" != 146993bc1db0719d11614b1540bac28a10e1fd8549a2eba190f033a972803f25 ] &&
[ "$agent_sha" != aa66bb1028cc3cf4ee67c550f52f998422213fb68b84132ae64d9b2320b4bda9 ] || fail 'The published v0.2.3 package cannot enable the CLI update launcher.'
[ "$archive_sha" != 23ad5b372c6d0d97f24812feafde8682dfeb97bbbc66057a1f6f724a2915415c ] &&
[ "$agent_sha" != f3a635995410c4e1701c9764a8f921d485f6eef19e72da557909e7017ee49b52 ] || fail 'The published v0.2.2 package cannot enable repair or stopped upgrade.'
[ "$archive_sha" != 01fec07668a21c256c21e2214a7d3917d54d27d6810877239f059b33029bdab8 ] &&
[ "$agent_sha" != 16603e706e0219d1013fb0625d31345dfded95814589c02e45cc7137b1dcc9c9 ] || fail 'The published v0.2.0 package cannot enable Linux-root profile.'
[ "$archive_sha" != 6e797ab122ad2ff617f61342bad4379e6e1d849d6034deddfd1d5ef30bc58b0c ] &&
[ "$agent_sha" != 4e079da791f67e8a22c5bceb3625c694221cdb052fdf061835fe09dd32ea33ba ] || fail 'The published v0.1.0 package cannot enable v3.'
[ "$archive_sha" != 76538f53e72d2ae8605c1aaf14ff34b7e9daed02bca2e90c88e636479397adc9 ] &&
[ "$agent_sha" != aa7c1f9b8a454b6f2ce2855116dc0deb18bad4abd9e8eaa450aa33a9adb2d74a ] || fail 'Preview.1 cannot enable v3.'
[ "$#" = 0 ] || fail 'This future account installer takes no arguments.'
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
command -v getent >/dev/null 2>&1 || fail 'Missing required command: getent'
account_home=$(getent passwd "$uid" | LC_ALL=C awk -F: -v uid="$uid" 'NF==7 && $3==uid {if(++n==1) h=$6} END{if(n!=1||h!~/^\//)exit 1; print h}') || fail 'Current account home unavailable.'
home=$(canonical_directory "$account_home") || fail 'Invalid account home.'
[ "$home" = "$account_home" ] || fail 'Account home must be canonical.'
# Root-owned installation paths may not traverse links or directories writable
# by another account. Check from / to every existing installation ancestor.
root_safe_ancestors() {
    [ "$uid" = 0 ] || return 0
    walk=$1
    while :; do
        [ -d "$walk" ] && [ ! -L "$walk" ] && [ "$(stat -c %u "$walk")" = 0 ] || return 1
        permission=$(stat -c %a "$walk") || return 1
        [ $((0$permission & 022)) -eq 0 ] || return 1
        [ "$walk" != / ] || break
        walk=${walk%/*}
        [ -n "$walk" ] || walk=/
    done
}
root_safe_ancestors "$home" || fail 'Root account home has unsafe ownership or writable ancestors.'
[ "$home" != / ] && safe_path "$home" || fail 'Invalid HOME.'
cwd=$(canonical_directory .) || fail 'Invalid current directory.'
[ "$cwd" != / ] || cwd=$home
safe_path "$cwd" || fail 'Invalid working directory.'
prefix="$home/.local/share/ai-commander"
name=$(hostname | tr -cd 'A-Za-z0-9._-' | cut -c1-63)
[ -n "$name" ] || name=linux-device
relay=https://ai-commander.hcsi.cc
# Existing launches must match exact current-account profile and approved
# artifact before any status query, upgrade or local repair is offered.
existing=0
upgrade_needed=0
journal_present=0
if [ -e "$prefix" ] || [ -L "$prefix" ]; then
    receipt="$prefix/launch.json"; installed="$prefix/agent"
    root_safe_ancestors "$prefix" && [ -d "$prefix" ] && [ ! -L "$prefix" ] && [ "$(canonical_directory "$prefix")" = "$prefix" ] && [ "$(stat -c '%u:%a' "$prefix")" = "$uid:700" ] &&
    [ -f "$installed" ] && [ ! -L "$installed" ] && [ "$(stat -c '%u:%a:%h' "$installed")" = "$uid:700:1" ] &&
    [ -f "$receipt" ] && [ ! -L "$receipt" ] && [ "$(stat -c '%u:%a:%h' "$receipt")" = "$uid:600:1" ] &&
    [ "$(stat -c %s "$receipt")" -le 2097152 ] && [ "$(stat -c %s "$installed")" -le 536870912 ] || fail 'Existing installation could not be safely identified; no changes made.'
    existing=1
    if [ -e "$prefix/.upgrade.json" ] || [ -L "$prefix/.upgrade.json" ]; then
        [ -f "$prefix/.upgrade.json" ] && [ ! -L "$prefix/.upgrade.json" ] &&
        [ "$(stat -c '%u:%a:%h' "$prefix/.upgrade.json")" = "$uid:600:1" ] &&
        [ "$(stat -c %s "$prefix/.upgrade.json")" -le 2098176 ] || fail 'Unexpected upgrade journal; no changes made.'
        journal_present=1
    fi
    before_receipt=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$receipt")
    before_image=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$installed")
    installed_sha=$(sha256sum "$installed" | awk '{print $1}')
    case "$installed_sha" in
      f3a635995410c4e1701c9764a8f921d485f6eef19e72da557909e7017ee49b52|aa66bb1028cc3cf4ee67c550f52f998422213fb68b84132ae64d9b2320b4bda9) upgrade_needed=1;;
      16603e706e0219d1013fb0625d31345dfded95814589c02e45cc7137b1dcc9c9)
        fail 'Existing v0.2.0 OS-user installation retained. A separately verified stopped upgrade is required; no changes made.';;
      aa7c1f9b8a454b6f2ce2855116dc0deb18bad4abd9e8eaa450aa33a9adb2d74a|4e079da791f67e8a22c5bceb3625c694221cdb052fdf061835fe09dd32ea33ba)
        fail 'Existing scoped installation retained. This fresh OS-user flow never expands its authorization; use the separately verified scoped upgrade workflow.';;
    esac
    [ "$installed_sha" = "$agent_sha" ] || [ "$upgrade_needed" = 1 ] || fail 'Existing version is not an approved upgrade source; no changes made.'
    [ "$journal_present" = 0 ] || upgrade_needed=1
    before_hash=$(sha256sum "$receipt" | awk '{print $1}')
    iconv -f UTF-8 -t UTF-8 "$receipt" >/dev/null || fail 'Existing receipt is invalid; no changes made.'
    # Accept any order of the exact canonical pretty-printed fields (including
    # serde_json Value's sorted layout written by the web updater). Do not
    # interpret escapes, accept duplicate/unknown keys, or change the receipt.
    # The independent second pass validates every value and the original size.
    bytes=$(LC_ALL=C awk '
      function bad(){failed=1;exit 1}
      function field(line,indent,allowed,seen,values,  pos,key,value){
        if(index(line,indent "\"")!=1)bad()
        pos=index(substr(line,length(indent)+2),"\"")
        if(!pos)bad()
        key=substr(line,length(indent)+2,pos-1)
        if(!(key in allowed)||key in seen)bad()
        if(substr(line,length(indent)+pos+2,2)!=": ")bad()
        value=substr(line,length(indent)+pos+4)
        if(value=="")bad()
        seen[key]=1
        values[key]=value
        return key
      }
      BEGIN{
        split("version relay root name sha256 allow_write allow_remote_https commands os_user_grant",top_order," ")
        split("access_mode consent_version consent_subject cwd relay_origin",grant_order," ")
        for(i=1;i<=9;i++)top_allowed[top_order[i]]=1
        for(i=1;i<=5;i++)grant_allowed[grant_order[i]]=1
        top_more=1;grant_more=1
      }
      NR==1{if($0!="{")bad();next}
      in_grant{
        if($0=="  }"||$0=="  },"){
          if(grant_count!=5||grant_more)bad()
          in_grant=0;top_more=($0=="  },");next
        }
        if(!grant_more)bad()
        k=field($0,"    ",grant_allowed,grant_seen,grant_values)
        grant_more=(substr(grant_values[k],length(grant_values[k]),1)==",")
        if(grant_more)grant_values[k]=substr(grant_values[k],1,length(grant_values[k])-1)
        grant_count++;next
      }
      $0=="}"{if(top_more||top_count!=9||closed)bad();closed=1;next}
      {
        if(closed||!top_more)bad()
        k=field($0,"  ",top_allowed,top_seen,top_values);top_count++
        if(k=="os_user_grant"){
          if(top_values[k]!="{")bad()
          in_grant=1;next
        }
        top_more=(substr(top_values[k],length(top_values[k]),1)==",")
        if(top_more)top_values[k]=substr(top_values[k],1,length(top_values[k])-1)
      }
      END{
        if(failed||NR!=17||!closed||in_grant||top_count!=9||grant_count!=5)exit 1
        print "{"
        for(i=1;i<=8;i++){k=top_order[i];print "  \"" k "\": " top_values[k] ","}
        print "  \"os_user_grant\": {"
        for(i=1;i<=5;i++){k=grant_order[i];print "    \"" k "\": " grant_values[k] (i<5?",":"")}
        print "  }";print "}"
      }
    ' "$receipt" | LC_ALL=C AIC_UID="$uid" AIC_SHA="$installed_sha" AIC_RELAY="$relay" AIC_PROFILE="$access_mode" AIC_SCHEMA="$receipt_version" AIC_JOURNAL="$journal_present" AIC_TARGET="$agent_sha" awk '
      function quoted(q, d,i,c){if(length(q)<2||substr(q,1,1)!="\""||substr(q,length(q),1)!="\"") return 0;d="";for(i=2;i<length(q);i++){c=substr(q,i,1);if(c=="\\"){i++;if(i>=length(q))return 0;c=substr(q,i,1);if(c!="\\"&&c!="\"")return 0}else if(c=="\""||c~/[[:cntrl:]]/)return 0;d=d c}if(d~/\302[\200-\237]/)return 0;decoded=d;return 1}
      function bad(){failed=1;exit 1}
      {n+=length($0)}
      NR==1 {if($0!="{")bad()}
      NR==2 {if($0!="  \"version\": " ENVIRON["AIC_SCHEMA"] ",")bad()}
      NR==3 {if($0!="  \"relay\": \"" ENVIRON["AIC_RELAY"] "/\",")bad()}
      NR==4 {if(index($0,"  \"root\": ")!=1||substr($0,length($0),1)!=",")bad();q=substr($0,11,length($0)-11);if(!quoted(q)||decoded!~/^\//||decoded=="/"||decoded~/\/\/|\/\.\.?($|\/)/||decoded~/\/$/)bad();root=q}
      NR==5 {if($0!~/^  "name": "[A-Za-z0-9._-]+",$/||length($0)>76)bad()}
      NR==6 {if($0!="  \"sha256\": \"" ENVIRON["AIC_SHA"] "\"," && !(ENVIRON["AIC_JOURNAL"]=="1" && ENVIRON["AIC_SHA"]==ENVIRON["AIC_TARGET"] && ($0=="  \"sha256\": \"f3a635995410c4e1701c9764a8f921d485f6eef19e72da557909e7017ee49b52\"," || $0=="  \"sha256\": \"aa66bb1028cc3cf4ee67c550f52f998422213fb68b84132ae64d9b2320b4bda9\",")))bad()}
      NR==7 {if($0!="  \"allow_write\": false,")bad()}
      NR==8 {if($0!="  \"allow_remote_https\": true,")bad()}
      NR==9 {if($0!="  \"commands\": [],")bad()}
      NR==10 {if($0!="  \"os_user_grant\": {")bad()}
      NR==11 {if($0!="    \"access_mode\": \"" ENVIRON["AIC_PROFILE"] "\",")bad()}
      NR==12 {if($0!="    \"consent_version\": 1,")bad()}
      NR==13 {if($0!="    \"consent_subject\": \"uid:" ENVIRON["AIC_UID"] "\",")bad()}
      NR==14 {if($0!="    \"cwd\": " root ",")bad()}
      NR==15 {if($0!="    \"relay_origin\": \"" ENVIRON["AIC_RELAY"] "\"")bad()}
      NR==16 {if($0!="  }")bad()}
      NR==17 {if($0!="}")bad()}
      END{if(failed||NR!=17)exit 1;print n+16}
    ') || fail 'Existing receipt could not be independently verified; no changes made.'
    [ "$bytes" = "$(stat -c %s "$receipt")" ] &&
    [ "$before_hash" = "$(sha256sum "$receipt" | awk '{print $1}')" ] &&
    [ "$installed_sha" = "$(sha256sum "$installed" | awk '{print $1}')" ] &&
    [ ! -L "$receipt" ] && [ ! -L "$installed" ] &&
    [ "$before_receipt" = "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$receipt")" ] &&
    [ "$before_image" = "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$installed")" ] || fail 'Existing installation changed during comparison; no changes made.'
fi
# Locale is a private current-account preference, never authorization.
# A fixed web locale alias or the verified updater may select zh/en. With
# no explicit choice, preserve the safely stored value, otherwise OS locale.
locale_path="$prefix/installer-locale"
read_cli_locale() {
    [ -f "$locale_path" ] && [ ! -L "$locale_path" ] &&
    [ "$(stat -c '%u:%a:%h:%s' "$locale_path")" = "$uid:600:1:3" ] || return 1
    if printf 'zh\n' | cmp -s "$locale_path" -; then printf '%s\n' zh
    elif printf 'en\n' | cmp -s "$locale_path" -; then printf '%s\n' en
    else return 1; fi
}
if [ "$existing" = 1 ] && { [ -e "$locale_path" ] || [ -L "$locale_path" ]; }; then
    saved_locale=$(read_cli_locale) || fail 'Unsafe installed language preference; no changes made.'
    [ -n "$locale_override" ] || installer_locale=$saved_locale
fi
case "$installer_locale" in zh) chinese=1;; en) chinese=0;; *) fail 'Unsupported installer language.';; esac
if [ "$chinese" = 1 ]; then
    if [ "$uid" = 0 ]; then
        scope_notice="root（UID 0），允许的文件和终端操作拥有整台机器的 root 权限。"
    else
        scope_notice="当前系统用户正常可访问的文件和允许的终端操作。"
    fi
fi

for dir in "$home/.local" "$home/.local/share"; do
    if [ -e "$dir" ] || [ -L "$dir" ]; then
        [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(canonical_directory "$dir")" = "$dir" ] && [ "$(stat -c %u "$dir")" = "$uid" ] && root_safe_ancestors "$dir" || fail "Unsafe installation parent."
    fi
done
# Same current account only; never overwrite an unrelated PATH entry and
# never require elevated privilege to install this convenience symlink.
# Invoked only after a verified fresh install or explicitly confirmed upgrade.
install_cli_launcher() {
    cli_dir="$home/.local/bin"
    cli="$cli_dir/ai-commander"
    for cli_parent in "$home/.local" "$cli_dir"; do
        if [ ! -e "$cli_parent" ] && [ ! -L "$cli_parent" ]; then
            mkdir -- "$cli_parent" || return 1
        fi
        [ -d "$cli_parent" ] && [ ! -L "$cli_parent" ] &&
        [ "$(canonical_directory "$cli_parent")" = "$cli_parent" ] &&
        [ "$(stat -c %u "$cli_parent")" = "$uid" ] &&
        root_safe_ancestors "$cli_parent" || return 1
        cli_mode=$(stat -c %a "$cli_parent") || return 1
        [ $((0$cli_mode & 022)) -eq 0 ] || return 1
    done
    # The exact target was verified by the native install/upgrade flow.
    [ -f "$prefix/agent" ] && [ ! -L "$prefix/agent" ] &&
    [ "$(stat -c '%u:%a:%h' "$prefix/agent")" = "$uid:700:1" ] &&
    [ "$(sha256sum "$prefix/agent" | awk '{print $1}')" = "$agent_sha" ] || return 1
    if [ ! -e "$cli" ] && [ ! -L "$cli" ]; then
        ln -sT -- "$prefix/agent" "$cli" || return 1
    fi
    [ -L "$cli" ] && [ "$(stat -c %u "$cli")" = "$uid" ] &&
    [ "$(readlink "$cli")" = "$prefix/agent" ] || return 1
}
persist_cli_locale() {
    # Preference write only after successful explicit install/upgrade. The
    # verified private prefix is owned by this account. Do not follow links.
    (
        set -eu
        [ -d "$prefix" ] && [ ! -L "$prefix" ] &&
        [ "$(canonical_directory "$prefix")" = "$prefix" ] &&
        [ "$(stat -c '%u:%a' "$prefix")" = "$uid:700" ] &&
        root_safe_ancestors "$prefix" || exit 1
        case "$installer_locale" in zh|en) :;; *) exit 1;; esac
        old_locale_stamp=
        if [ -e "$locale_path" ] || [ -L "$locale_path" ]; then
            old_locale=$(read_cli_locale) || exit 1
            [ "$old_locale" != "$installer_locale" ] || exit 0
            old_locale_stamp=$(stat -c '%d:%i:%u:%a:%h:%s:%y:%z' "$locale_path") || exit 1
        fi
        locale_temp=$(mktemp "$prefix/.installer-locale.XXXXXXXX") || exit 1
        trap 'rm -f -- "$locale_temp"' EXIT
        printf '%s\n' "$installer_locale" > "$locale_temp" || exit 1
        chmod 0600 "$locale_temp" || exit 1
        [ "$(stat -c '%u:%a:%h:%s' "$locale_temp")" = "$uid:600:1:3" ] || exit 1
        if [ -z "$old_locale_stamp" ]; then
            ln -T -- "$locale_temp" "$locale_path" || exit 1
        else
            [ "$(stat -c '%d:%i:%u:%a:%h:%s:%y:%z' "$locale_path")" = "$old_locale_stamp" ] || exit 1
            read_cli_locale >/dev/null || exit 1
            mv -T -- "$locale_temp" "$locale_path" || exit 1
        fi
    )
}
report_cli_launcher() {
    if [ "$1" = create ]; then
        if ! persist_cli_locale; then
            if [ "$chinese" = 1 ]; then printf '%s\n' '安装已验证，但未能安全保存语言偏好。' >&2
            else printf '%s\n' 'The installation is verified, but its language preference could not be saved safely.' >&2; fi
        fi
        if ! install_cli_launcher; then
            if [ "$chinese" = 1 ]; then printf '%s\n' '安装已验证，但未能安全创建当前用户的命令；未覆盖已有命令。' >&2
            else printf '%s\n' 'The installation is verified, but its current-account CLI path could not be installed safely. Existing PATH entries were not overwritten.' >&2; fi
            printf 'Use the verified installed executable directly: %s update\n' "$prefix/agent" >&2
            return 0
        fi
    fi
    cli_dir="$home/.local/bin"; cli="$cli_dir/ai-commander"
    if [ -L "$cli" ] && [ "$(stat -c %u "$cli")" = "$uid" ] &&
        [ "$(readlink "$cli")" = "$prefix/agent" ]; then
        found=$(PATH="$caller_path" command -v ai-commander 2>/dev/null || :)
        if [ "$found" = "$cli" ]; then
            if [ "$chinese" = 1 ]; then printf '%s\n' '以后更新：ai-commander update'
            else printf '%s\n' 'Update later: ai-commander update'; fi
        else
            if [ "$chinese" = 1 ]; then printf '当前 PATH 未包含命令，使用："%s" update\n' "$cli"
            else printf 'PATH does not resolve the installed AI Commander launcher; use: "%s" update\n' "$cli"; fi
        fi
    else
        printf 'Use the verified installed executable directly: "%s" update\n' "$prefix/agent"
    fi
}

tmp=$(mktemp -d "/tmp/aic-os-user.XXXXXXXX")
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
download_package() {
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
}

if [ "$uid" != 0 ]; then command -v sudo >/dev/null 2>&1 || fail 'Systemd registration requires local administrator authorization (sudo).'; fi
for cmd in systemctl journalctl date sed wc readlink timeout; do command -v "$cmd" >/dev/null 2>&1 || fail "Boot setup requires $cmd."; done
case "$prefix" in *[!A-Za-z0-9/._\ -]*) fail 'Install path is not supported by the fixed systemd unit.';; esac
# Existing service operations never replace or adopt an unknown unit. Generate
# the identical fixed unit from the previous release and compare its bytes.
existing_stage="$tmp/existing-ai-commander.service"
make_existing_stage() {
    stage="$existing_stage"
    u=$uid; g=$gid; p=$prefix
cat >"$stage" <<EOF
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
existing_dest=/etc/systemd/system/ai-commander.service
verify_existing_unit() {
    [ -f "$existing_dest" ] && [ ! -L "$existing_dest" ] &&
    [ "$(stat -c '%u:%g:%a:%h' "$existing_dest")" = 0:0:644:1 ] &&
    cmp -s "$existing_stage" "$existing_dest" &&
    [ "$(systemctl show -p LoadState ai-commander.service)" = LoadState=loaded ] &&
    [ "$(systemctl show -p FragmentPath ai-commander.service)" = "FragmentPath=$existing_dest" ] &&
    [ "$(systemctl show -p DropInPaths ai-commander.service)" = DropInPaths= ]
}
existing_pid() {
    current=$(systemctl show -p MainPID ai-commander.service) || return 1
    current=${current#MainPID=}
    case "$current" in ''|0|*[!0-9]*) return 1;; esac
    [ "$(readlink -f "/proc/$current/exe")" = "$prefix/agent" ] || return 1
    awk -v u="$uid" -v g="$gid" '
        /^Uid:/ {uid=($2==u && $3==u && $4==u && $5==u)}
        /^Gid:/ {gid=($2==g && $3==g && $4==g && $5==g)}
        END {exit !(uid && gid)}
    ' "/proc/$current/status" || return 1
    printf '%s\n' "$current"
}
existing_stopped() {
    verify_existing_unit && [ "$(systemctl show -p MainPID ai-commander.service)" = MainPID=0 ] || return 1
    case "$(systemctl show -p ActiveState ai-commander.service)" in ActiveState=inactive|ActiveState=failed) return 0;; *) return 1;; esac
}
stop_existing_gracefully() {
    verify_existing_unit || return 1
    if existing_stopped; then return 0; fi
    systemctl is-active --quiet ai-commander.service || return 1
    pid=$(existing_pid) || return 1
    stamp=$(proc_stamp "$pid") || return 1
    [ -n "$stamp" ] && verify_existing_unit && [ "$(existing_pid)" = "$pid" ] &&
    [ "$(proc_stamp "$pid")" = "$stamp" ] || return 1
    # Release the native runtime lock through its own TERM handler. Do not
    # use systemctl stop (which can force-kill on timeout) or any SIGKILL.
    if ! admin systemctl kill --signal=SIGTERM --kill-who=main ai-commander.service; then
        existing_stopped && return 0
        return 1
    fi
    n=0
    while [ "$n" -lt 45 ]; do
        verify_existing_unit || return 1
        # PID can disappear between consecutive manager/proc observations
        # as the native runtime exits. Zero or a vanished proc is not a
        # different process; wait for the exact unit to become inactive.
        observed=$(systemctl show -p MainPID ai-commander.service) || return 1
        case "$observed" in
            MainPID=0)
                if existing_stopped; then return 0; fi;;
            "MainPID=$pid")
                observed_stamp=$(proc_stamp "$pid" || :)
                [ -z "$observed_stamp" ] || [ "$observed_stamp" = "$stamp" ] || return 1;;
            *) return 1;;
        esac
        sleep 1
        n=$((n+1))
    done
    return 1
}
confirm_local_operation() {
    if [ "$chinese" = 1 ]; then
        printf 'y 继续（默认允许官方签名网页更新，保留已有设置），回车取消 [y/N] ' >/dev/tty || fail 'Local terminal required.'
    else
        printf 'y Continue (official signed web updates on by default; keeps existing setting), Enter to cancel [y/N] ' >/dev/tty || fail 'Local terminal required.'
    fi
    IFS= read -r answer </dev/tty || fail 'No local confirmation.'
    case "$answer" in y|Y) ;; *) fail "$1";; esac
}
start_existing_verified() {
    existing_stopped || return 1
    admin systemctl start ai-commander.service || return 1
    deadline=$(($(date +%s)+60))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        verify_existing_unit && systemctl is-active --quiet ai-commander.service || return 1
        if pid=$(existing_pid) &&
            admin journalctl --no-pager -o cat -n 100 _SYSTEMD_UNIT=ai-commander.service "_PID=$pid" |
                grep -Fxq 'Verified native OS-user runtime ready (foreground session).'; then
            stamp=$(proc_stamp "$pid") || return 1
            [ -n "$stamp" ] && [ "$(existing_pid)" = "$pid" ] &&
            [ "$(proc_stamp "$pid")" = "$stamp" ] && verify_existing_unit &&
            systemctl is-active --quiet ai-commander.service || return 1
            return 0
        fi
        sleep 1
    done
    return 1
}
if [ "$existing" = 1 ]; then
    make_existing_stage
    verify_existing_unit || fail 'Existing systemd unit is missing or is not the exact supported unit. Nothing was changed; inspect the local installation.'
    was_running=0
    if [ "$upgrade_needed" = 1 ]; then
        download_package
        if systemctl is-active --quiet ai-commander.service; then
            existing_pid >/dev/null || fail 'Existing service process identity is uncertain; no changes made.'
            was_running=1
        else
            existing_stopped || fail 'Existing service is not provably stopped; no changes made.'
        fi
        if [ "$chinese" = 1 ]; then
            printf '\n更新到 %s（UID %s）。保留配对和权限；仅优雅停止并恢复当前已验证服务。\n' "$version" "$uid" >/dev/tty || fail 'Local terminal required.'
        else
            printf '\nUpdate to %s (UID %s). Keep pairing and permissions; gracefully restart only the verified running service.\n' "$version" "$uid" >/dev/tty || fail 'Local terminal required.'
        fi
        confirm_local_operation 'Cancelled; no installed state or service changes.'
        [ "$before_hash" = "$(sha256sum "$receipt" | awk '{print $1}')" ] &&
        [ "$installed_sha" = "$(sha256sum "$installed" | awk '{print $1}')" ] &&
        [ "$before_receipt" = "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$receipt")" ] &&
        [ "$before_image" = "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$installed")" ] &&
        verify_existing_unit || fail 'Existing installation or unit changed; no changes made.'
        if [ "$was_running" = 1 ]; then
            stop_existing_gracefully || fail 'The verified service did not stop gracefully. No upgrade performed; stop it locally before retrying.'
        fi
        existing_stopped || fail 'Existing service is not provably stopped; no upgrade performed.'
        if ! "$binary" upgrade --prefix "$prefix" --sha256 "$agent_sha" --from-sha256 "$installed_sha" --preserve-os-user; then
            # Never start a partially upgraded executable. Restore the
            # previously running exact unchanged installation only when no
            # journal exists and both original bytes/identity still match.
            if [ "$was_running" = 1 ] && [ ! -e "$prefix/.upgrade.json" ] &&
                [ ! -L "$prefix/.upgrade.json" ] &&
                [ "$before_hash" = "$(sha256sum "$receipt" | awk '{print $1}')" ] &&
                [ "$installed_sha" = "$(sha256sum "$installed" | awk '{print $1}')" ] &&
                [ "$before_receipt" = "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$receipt")" ] &&
                [ "$before_image" = "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$installed")" ]; then
                start_existing_verified || :
            fi
            fail 'Upgrade was not confirmed. If an upgrade journal remains, rerun this same verified package; service was not started with partial state.'
        fi
        [ "$(sha256sum "$installed" | awk '{print $1}')" = "$agent_sha" ] &&
        [ ! -e "$prefix/.upgrade.json" ] && [ ! -L "$prefix/.upgrade.json" ] ||
            fail 'Upgraded image or journal state could not be verified; service left stopped.'
    fi
    status=$("$installed" remote --status-os-user-pair --prefix "$prefix") ||
        fail 'Pairing status unavailable or unverified. No credentials were removed and no pairing was attempted.'
    case "$status" in
        'Verified OS-user pairing status: paired.')
            if [ "$was_running" = 1 ]; then
                start_existing_verified || fail 'Upgraded pairing retained; authenticated service restart not confirmed.'
                if [ "$chinese" = 1 ]; then printf 'AI Commander %s 已更新并使用原配对验证在线。\n' "$version"
                else printf '%s\n' "AI Commander $version upgraded and verified online with the same pairing."; fi
            else
                if [ "$chinese" = 1 ]; then printf 'AI Commander %s 已安装，原配对和服务状态不变。\n' "$version"
                else printf '%s\n' "AI Commander $version installed; pairing retained. Existing service state unchanged."; fi
            fi
            if [ "$upgrade_needed" = 1 ]; then report_cli_launcher create; else report_cli_launcher existing; fi
            exit 0;;
        'Verified OS-user pairing status: revoked.'|'Verified OS-user pairing status: unpaired.')
            printf '%s\n' "$status" >/dev/tty
            if [ "$chinese" = 1 ]; then
                printf '\n通过浏览器重新配对，保留当前账户和权限，验证后启动服务。\n' >/dev/tty || fail 'Local terminal required.'
            else
                printf '\nPair again in the browser; keep current account and permissions, then start the verified service.\n' >/dev/tty || fail 'Local terminal required.'
            fi
            confirm_local_operation 'Cancelled; existing local pairing retained.'
            # Explicit repair consent is required, and no uncertain service
            # can be stopped or replaced by this flow.
            stop_existing_gracefully || fail 'The verified service did not stop gracefully; no pairing repair performed.'
            "$installed" remote --repair-os-user-pair --prefix "$prefix" || fail 'Pairing repair not confirmed; service left stopped. Inspect the local pairing state before retrying.'
            probe_log="$tmp/repair-probe.log"
            if ! timeout --foreground --signal=TERM 300s "$installed" remote --probe-os-user-ready --prefix "$prefix" >"$probe_log" 2>&1 ||
                ! grep -Fxq 'Verified native OS-user readiness probe completed and stopped.' "$probe_log"; then
                cat "$probe_log"
                fail 'New pairing retained, but authenticated readiness was not confirmed; service left stopped.'
            fi
            cat "$probe_log"
            start_existing_verified || fail 'New pairing retained; authenticated service startup not confirmed.'
            if [ "$chinese" = 1 ]; then printf '%s\n' 'AI Commander 已重新配对并验证在线。'
            else printf '%s\n' 'AI Commander pairing repaired and verified online.'; fi
            if [ "$upgrade_needed" = 1 ]; then report_cli_launcher create; else report_cli_launcher existing; fi
            exit 0;;
        *) fail 'Unexpected authenticated pairing status; no repair performed.';;
    esac
fi
download_package
load=$(systemctl show -p LoadState ai-commander.service 2>/dev/null) || :
[ "$load" = LoadState=not-found ] || fail 'Systemd unavailable or ai-commander.service already exists; no changes.'
# One explicit local consent. This records dormant intent, not an active
# file/terminal permission grant; future active policy needs independent proof.
if [ "$chinese" = 1 ]; then
    printf '\n安装 AI Commander %s（UID %s）\n目录：%s\n权限：%s\n浏览器配对后，以当前用户后台运行并开机启动；ChatGPT 审批不变。\n' "$version" "$uid" "$cwd" "$scope_notice" >/dev/tty || fail 'Local terminal required.'
else
    printf '\nInstall AI Commander %s (UID %s)\nWorking directory: %s\nScope: %s\nAfter browser pairing, start in the background at boot as this account; ChatGPT approvals unchanged.\n' "$version" "$uid" "$cwd" "$scope_notice" >/dev/tty || fail 'Local terminal required.'
fi
confirm_local_operation 'Cancelled; no installed state.'
# Only create ordinary-account parents after consent; native validates and
# creates the fresh prefix itself with exact modes and no existing state.
for dir in "$home/.local" "$home/.local/share"; do
    [ -e "$dir" ] || mkdir -- "$dir" || fail 'Cannot create installation parent.'
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(canonical_directory "$dir")" = "$dir" ] && [ "$(stat -c %u "$dir")" = "$uid" ] && root_safe_ancestors "$dir" || fail 'Unsafe installation parent.'
done
[ ! -e "$prefix" ] && [ ! -L "$prefix" ] || fail 'Installation appeared; no scope changes.'
"$binary" install --prefix "$prefix" --sha256 "$agent_sha" --relay "$relay" --allow-remote-https --root "$cwd" --name "$name" --access-mode "$access_mode" "$consent_flag" || fail 'Dormant install failed; no fallback or service startup.'
# Exact canonical serde JSON equals the only permitted fresh receipt. Encode
# local path bytes as JSON strings without shell eval or interpreting escapes.
jq_string() {
    LC_ALL=C AIC_JSON_INPUT="$1" awk 'BEGIN{v=ENVIRON["AIC_JSON_INPUT"];printf "\"";for(i=1;i<=length(v);i++){c=substr(v,i,1);if(c=="\\" || c=="\"")printf "\\";printf "%s",c}printf "\""}'
}
cwd_json=$(jq_string "$cwd"); name_json=$(jq_string "$name")
relay_json=$(jq_string "$relay/"); origin_json=$(jq_string "$relay")
printf '{\n  "version": %s,\n  "relay": %s,\n  "root": %s,\n  "name": %s,\n  "sha256": "%s",\n  "allow_write": false,\n  "allow_remote_https": true,\n  "commands": [],\n  "os_user_grant": {\n    "access_mode": "%s",\n    "consent_version": 1,\n    "consent_subject": "uid:%s",\n    "cwd": %s,\n    "relay_origin": %s\n  }\n}' "$receipt_version" "$relay_json" "$cwd_json" "$name_json" "$agent_sha" "$access_mode" "$uid" "$cwd_json" "$origin_json" > "$tmp/expected-launch"
private_exact() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u:%a:%h' "$1")" = "$uid:$2:1" ]
}
verify_install() {
    root_safe_ancestors "$prefix" && [ -d "$prefix" ] && [ ! -L "$prefix" ] && [ "$(canonical_directory "$prefix")" = "$prefix" ] && [ "$(stat -c '%u:%a' "$prefix")" = "$uid:700" ] &&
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
# The verified native probe authenticates ReadyAck and control Ping/Pong,
# executes no jobs, then closes and proves its own runtime cleanup. Require
# exact success and marker; do not infer readiness from a process being alive.
pair_log="$tmp/pairing.log"
: >"$pair_log"
probe_rc=0
timeout --foreground --signal=TERM --kill-after=15s 300s "$prefix/agent" remote --probe-os-user-ready --prefix "$prefix" >"$pair_log" 2>&1 || probe_rc=$?
cat "$pair_log"
[ "$probe_rc" = 0 ] && grep -Fxq 'Verified native OS-user readiness probe completed and stopped.' "$pair_log" || fail 'Authenticated readiness probe failed or timed out; locally verified installation retained, no service created.'
verify_install || fail 'Installation changed during readiness probe; no boot service.'
private_exact "$prefix/os-user-pair.json" 600 || fail 'Verified pair receipt changed before boot; no service created.'
printf '%s\n' 'Authenticated readiness probe completed and stopped; preparing the authorized boot service.'

# The already-approved fixed unit is produced without asking again.
# Root independently reconstructs and compares exactly these bytes.
stage="$tmp/ai-commander.service"
u=$uid; g=$gid; p=$prefix
cat >"$stage" <<EOF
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
cat "$stage" >/dev/tty
load=$(systemctl show -p LoadState ai-commander.service 2>/dev/null) || :
[ "$load" = LoadState=not-found ] || fail 'Service appeared before registration; no existing service was modified.'
[ "$(id -u):$(id -g):$(id -ru):$(id -rg)" = "$uid:$gid:$uid:$gid" ] || fail 'Installing identity changed before registration.'
# Root does not trust or blindly copy user-controlled unit text. It generates
# the fixed, selected-UID resume-only unit itself, checks against native
# generation and publishes only to the fixed systemd destination, no-clobber.
boot_receipt=$(admin sh -c '
    set -eu
    umask 077
    p=$1; u=$2; g=$3
    case "$u:$g" in *[!0-9:]*) exit 1;; esac
    [ -n "$u" ] && [ -n "$g" ] && [ "$(id -u)" = 0 ] || exit 1
    if [ "$u:$g" = 0:0 ]; then
        # Only direct invocation by the root installer, not a broadened sudo broker.
        [ -z "${SUDO_UID-}" ] && [ -z "${SUDO_GID-}" ] || exit 1
    else
        [ "$u" != 0 ] && [ "$g" != 0 ] && [ "$u" = "${SUDO_UID-}" ] && [ "$g" = "${SUDO_GID-}" ] || exit 1
    fi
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
ExecStart="$p/agent" remote --resume-os-user --prefix "$p"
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
' sh "$prefix" "$uid" "$gid" <"$stage") || fail 'Administrator registration was refused or failed; locally verified installation retained.'
# A receipt binds cleanup to the exact root-owned unit we just created.
# The ordinary account cannot change systemd unit ownership or contents.
# Never stop/remove an unrelated service or one with unexpected drop-ins.
unit_dest=/etc/systemd/system/ai-commander.service
verify_new_unit() {
    current=$(admin stat -c '%d:%i:%u:%g:%a:%h' -- "$unit_dest") || return 1
    [ "$current" = "$boot_receipt:1" ] || return 1
    admin cmp -s "$stage" "$unit_dest" || return 1
    fragment=$(systemctl show -p FragmentPath ai-commander.service) || return 1
    dropins=$(systemctl show -p DropInPaths ai-commander.service) || return 1
    [ "$fragment" = "FragmentPath=$unit_dest" ] && [ "$dropins" = DropInPaths= ]
}
rollback_new_unit() {
    verify_new_unit || return 1
    admin systemctl stop ai-commander.service || return 1
    admin systemctl disable ai-commander.service || return 1
    # Re-check after stop/disable, then verify exact inode, owner, mode,
    # link count and bytes inside root's fixed-path cleanup helper.
    verify_new_unit || return 1
    admin sh -c '
        set -eu
        d=/etc/systemd/system/ai-commander.service
        test ! -L "$d" && test -f "$d" || exit 1
        [ "$(stat -c "%d:%i:%u:%g:%a:%h" -- "$d")" = "$1:1" ]
        cmp -s "$d" -
        rm -- "$d"
    ' sh "$boot_receipt" <"$stage" || return 1
    boot_receipt=
    admin systemctl daemon-reload || {
        printf '%s\n' 'New unit file was removed, but systemd reload failed; run systemctl daemon-reload.' >&2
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
    fail "$error Could not safely finish rollback. Review: systemctl status ai-commander.service; if it is the newly created exact unit, stop/disable it and remove it before running systemctl daemon-reload. Paired installation retained."
}
case "$boot_receipt" in ''|*[!0-9:]*) fail 'Could not verify new unit receipt; inspect the newly created unit before enabling it.';; esac
admin cmp -s "$stage" "$unit_dest" || post_failure 'Unit comparison failed; service not enabled.'
admin systemctl daemon-reload || post_failure 'Systemd reload failed; service not enabled.'
verify_new_unit || post_failure 'Unexpected effective service or overrides; service not enabled.'
admin systemctl enable ai-commander.service || post_failure 'Service enable failed.'
admin systemctl start ai-commander.service || post_failure 'Service start failed.'
systemctl is-enabled --quiet ai-commander.service || post_failure 'Could not verify boot enablement.'
deadline=$(($(date +%s)+60))
while :; do
    systemctl is-active --quiet ai-commander.service || post_failure 'Service stopped before device was ready.'
    main=$(systemctl show -p MainPID ai-commander.service)
    main=${main#MainPID=}
    case "$main" in ''|0|*[!0-9]*) post_failure 'Could not verify service process.';; esac
    # Type=simple reports the starting PID before exec can finish. Wait for
    # authenticated readiness from that PID within the existing bounded
    # deadline, then validate the real account process and exact unit.
    if admin journalctl --no-pager -o cat -n 100 _SYSTEMD_UNIT=ai-commander.service "_PID=$main" | grep -Fxq 'Verified native OS-user runtime ready (foreground session).'; then
        main_stamp=$(proc_stamp "$main") || post_failure 'Ready process identity disappeared.'
        [ -n "$main_stamp" ] || post_failure 'Ready process identity disappeared.'
        if ! awk -v u="$uid" -v g="$gid" '
            /^Uid:/ {uid=($2==u && $3==u && $4==u && $5==u)}
            /^Gid:/ {gid=($2==g && $3==g && $4==g && $5==g)}
            END {exit !(uid && gid)}
        ' "/proc/$main/status"; then
            post_failure 'Service process identity could not be verified as the installing OS account.'
        fi
        [ "$(readlink -f "/proc/$main/exe")" = "$prefix/agent" ] || post_failure 'Service process executable identity could not be verified.'
        [ "$(systemctl show -p MainPID ai-commander.service)" = "MainPID=$main" ] &&
        [ "$(proc_stamp "$main")" = "$main_stamp" ] &&
        systemctl is-active --quiet ai-commander.service &&
        systemctl is-enabled --quiet ai-commander.service &&
        verify_new_unit || post_failure 'Ready process or service identity changed.'
        boot_done=1
        if [ "$chinese" = 1 ]; then
            printf '%s\n' 'AI Commander 已配对、后台运行并启用开机自启。'
            printf '%s\n' '服务使用安装时的系统用户运行。停止：systemctl stop ai-commander.service'
        else
            printf '%s\n' 'AI Commander paired, running in the background, and enabled for systemd boot startup.'
            printf '%s\n' 'The service runs as the installing OS account. Stop it with your local administrator authority: systemctl stop ai-commander.service'
        fi
        report_cli_launcher create
        exit 0
    fi
    [ "$(date +%s)" -lt "$deadline" ] || post_failure 'Service is active but relay readiness could not be verified.'
    sleep 1
done
)

