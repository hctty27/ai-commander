# BEGIN generated per-account Bash CLI PATH helper
# No profile is sourced or executed by the installer. After existing explicit
# install/upgrade consent, only ordinary safe files in the actual account home
# can receive this literal, idempotent block. Append, never reorder PATH.
cli_path_profile_block() {
    cat <<'AIC_CLI_PATH'
# >>> AI Commander CLI PATH >>>
case "${HOME-}" in
    /*)
        case ":${PATH-}:" in
            *":$HOME/.local/bin:"*) ;;
            *) PATH="${PATH:+$PATH:}$HOME/.local/bin"; export PATH ;;
        esac ;;
esac
# <<< AI Commander CLI PATH <<<
AIC_CLI_PATH
}

cli_path_profile_safe() {
    [ -f "$1" ] && [ ! -L "$1" ] &&
    [ "$(stat -c '%u:%h' "$1")" = "$uid:1" ] &&
    [ "$(stat -c %s "$1")" -le 1048576 ] || return 1
    profile_mode=$(stat -c %a "$1") || return 1
    [ $((0$profile_mode & 07022)) -eq 0 ] && [ $((0$profile_mode & 0200)) -ne 0 ]
}

cli_path_bash_syntax_ok() {
    # Reject syntax errors AND warnings (e.g. unterminated here-docs) without
    # executing profile commands or loading an externally supplied BASH_ENV.
    profile_diagnostic=$(env -i PATH=/usr/bin:/bin /bin/bash --noprofile --norc -n "$1" 2>&1) || return 1
    [ -z "$profile_diagnostic" ]
}

cli_path_write_bash_profile() (
    set -eu
    profile="$1"
    case "$profile" in "$home/.bashrc"|"$home/.bash_profile"|"$home/.bash_login"|"$home/.profile") ;; *) exit 1;; esac
    [ -d "$home" ] && [ ! -L "$home" ] &&
    [ "$(canonical_directory "$home")" = "$home" ] &&
    [ "$(stat -c %u "$home")" = "$uid" ] &&
    root_safe_ancestors "$home" || exit 1
    home_mode=$(stat -c %a "$home") || exit 1
    [ $((0$home_mode & 022)) -eq 0 ] || exit 1
    original=
    if [ -e "$profile" ] || [ -L "$profile" ]; then
        cli_path_profile_safe "$profile" || exit 1
        # Respect an existing marker, including a hand-edited block; never
        # append a duplicate or rewrite the user's custom PATH instructions.
        if grep -Fqx '# >>> AI Commander CLI PATH >>>' "$profile" ||
           grep -Fqx '# <<< AI Commander CLI PATH <<<' "$profile"; then
            grep -Fqx '# >>> AI Commander CLI PATH >>>' "$profile" &&
            grep -Fqx '# <<< AI Commander CLI PATH <<<' "$profile" || exit 1
            exit 0
        fi
        # Respect the common explicit Bash PATH assignments users already
        # manage themselves; do not try to interpret their surrounding logic.
        if LC_ALL=C grep -Eq '^[[:space:]]*(export[[:space:]]+)?PATH="(\$HOME/\.local/bin:\$PATH|\$PATH:\$HOME/\.local/bin|\$\{PATH:\+\$PATH:\}\$HOME/\.local/bin)"[[:space:]]*;?[[:space:]]*$' "$profile"; then
            exit 0
        fi
        cli_path_bash_syntax_ok "$profile" || exit 1
        original=$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$profile") || exit 1
    fi
    tmp_profile=$(mktemp "$home/.aic-cli-path.XXXXXXXX") || exit 1
    trap 'rm -f -- "$tmp_profile"' EXIT
    if [ -n "$original" ]; then
        # GNU cp preserves permissions/ACLs/ownership and xattrs or refuses.
        cp --preserve=mode,ownership,xattr -- "$profile" "$tmp_profile" || exit 1
        [ "$(stat -c '%u:%g:%a' "$profile")" = "$(stat -c '%u:%g:%a' "$tmp_profile")" ] || exit 1
    fi
    { printf '\n\n'; cli_path_profile_block; } >> "$tmp_profile" || exit 1
    # Syntax-check only with a clean environment. Never source existing files.
    cli_path_bash_syntax_ok "$tmp_profile" || exit 1
    if [ -z "$original" ]; then
        # Create only if absent; never clobber a profile created concurrently.
        ln -T -- "$tmp_profile" "$profile" || exit 1
    else
        cli_path_profile_safe "$profile" &&
        [ "$(stat -c '%d:%i:%u:%g:%a:%h:%s:%y:%z' "$profile")" = "$original" ] || exit 1
        mv -T -- "$tmp_profile" "$profile" || exit 1
    fi
)

install_cli_path_profiles() {
    # A login Bash sources the first available one of these files; a new
    # interactive Bash reads .bashrc. Avoid choosing a new login file that
    # would hide an existing one.
    case "$1" in */bash) ;; *) return 1;; esac
    [ -x /bin/bash ] || return 1
    case "$home" in *:*) return 1;; esac
    login_profile="$home/.profile"
    for candidate in "$home/.bash_profile" "$home/.bash_login" "$home/.profile"; do
        if [ -e "$candidate" ] || [ -L "$candidate" ]; then
            login_profile="$candidate"
            break
        fi
    done
    profile_result=0
    cli_path_write_bash_profile "$home/.bashrc" || profile_result=1
    cli_path_write_bash_profile "$login_profile" || profile_result=1
    return "$profile_result"
}

configure_cli_path_profiles() {
    # A caller's PATH may have been exported only for the current terminal.
    # Confirmed setup persists the safe block even when that PATH works now.
    # No-op checks never change startup files.
    [ "$1" = create ] || return 0
    login_shell=$(getent passwd "$uid" | LC_ALL=C awk -F: -v uid="$uid" 'NF==7 && $3==uid {if(++n==1) s=$7} END{if(n!=1)exit 1;print s}') || login_shell=
    if install_cli_path_profiles "$login_shell"; then
        if [ "$chinese" = 1 ]; then printf '%s\n' '当前账户的 Bash 命令路径已配置。'
        else printf '%s\n' 'CLI PATH configured for this account’s Bash shells.'; fi
    else
        if [ "$chinese" = 1 ]; then printf '%s\n' '部分或全部 shell 启动配置未安全更新；命令仍可通过完整路径使用。'
        else printf '%s\n' 'Some or all shell startup files could not be safely updated; the full executable path remains available.'; fi
    fi
}

report_cli_path_missing() {
    # The pipe-to-sh cannot alter its parent shell. Never reorder PATH if
    # another existing command already resolves under the same name.
    if [ -z "$2" ]; then configure_cli_path_profiles "$1"; fi
    if [ -z "$2" ]; then
        if [ "$chinese" = 1 ]; then printf '%s\n' '当前 Bash/sh 终端可执行：'
        else printf '%s\n' 'For the current Bash/sh terminal:'; fi
        printf '%s\n' 'export PATH="${PATH:+$PATH:}$HOME/.local/bin"' 'ai-commander version' 'ai-commander update'
    fi
    if [ "$chinese" = 1 ]; then printf '%s\n' '也可直接使用当前账户的程序（不依赖 PATH）：'
    else printf '%s\n' 'Or use the current account’s executable directly (independent of PATH):'; fi
    printf '%s\n' '"$HOME/.local/bin/ai-commander" version' '"$HOME/.local/bin/ai-commander" update'
}
# END generated per-account Bash CLI PATH helper
