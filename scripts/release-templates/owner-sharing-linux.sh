# Only the original installer confirmation grants this local owner-managed
# enrollment intent. The unattended signed web updater never invokes it.
ownership_sharing_notice() {
    if [ "$chinese" = 1 ]; then
        printf '%s\n' '继续即同意：配对账户的设备所有者可在网页中为选定成员或工作空间明确授权共享，不必每次在本机确认。' '每次授权最长 90 天。共享权限不超过当前系统账户；终端同时拥有该账户的读写能力（root 即系统级权限）。本机或账户可撤销共享。' >/dev/tty || fail 'Local terminal required.'
    else
        printf '%s\n' 'Continuing allows the paired device owner to explicitly share with selected members or workspaces on the website without another local prompt for each share.' 'Each grant lasts at most 90 days. Sharing is bounded by current OS-account permissions; terminal includes this account’s read/write capabilities (system-wide for root). Sharing can be revoked locally or by the account owner.' >/dev/tty || fail 'Local terminal required.'
    fi
}
enable_owner_sharing_after_confirmation() {
    # The installed native binary authenticates the existing pairing and
    # writes a separate private standing policy only on exact verified proof.
    # Older servers, revoked/unknown owner identity and network failure leave
    # personal access available. Never display untrusted native diagnostics.
    if "$1" remote --enable-owner-sharing --confirm-owner-managed-sharing --prefix "$prefix" >/dev/null 2>&1; then
        if [ "$chinese" = 1 ]; then printf '%s\n' '已验证本机所有者共享授权。实际共享仍须设备所有者在网页中明确授权。'
        else printf '%s\n' 'Verified local owner-managed sharing permission. Actual shares still require explicit owner authorization on the website.'; fi
    else
        if [ "$chinese" = 1 ]; then printf '%s\n' '无法验证新的所有者共享授权；保留当前配对及已有授权。' >&2
        else printf '%s\n' 'New owner-managed sharing could not be verified; keeping the existing pairing and existing permissions.' >&2; fi
    fi
}
