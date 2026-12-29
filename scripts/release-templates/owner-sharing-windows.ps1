# This helper is called only after the existing explicit local installer
# confirmation and authenticated pairing. Signed unattended updates do not
# invoke it. Do not expose diagnostic or credential material in the output.
function ShowOwnerSharingNotice {
 Say 'Continuing allows the paired device owner to explicitly share with selected members or workspaces on the website without another local prompt for each share.' '继续即同意：配对账户的设备所有者可在网页中为选定成员或工作空间明确授权共享，不必每次在本机确认。'
 Say 'Each grant lasts at most 90 days. Sharing is bounded by current OS-account permissions; terminal includes this account''s read/write capabilities. Sharing can be revoked locally or by the account owner.' '每次授权最长 90 天。共享权限不超过当前系统账户；终端同时拥有该账户的读写能力。本机或账户可撤销共享。'
}
function EnableOwnerSharingAfterConfirmation {
 $verifiedSharing=$false
 try{
   & $installed remote --enable-owner-sharing --confirm-owner-managed-sharing --prefix $prefix 2>&1 | Out-Null
   $verifiedSharing=($LASTEXITCODE -eq 0)
 }catch{}
 if($verifiedSharing){Say 'Verified local owner-managed sharing permission. Actual shares still require explicit owner authorization on the website.' '已验证本机所有者共享授权。实际共享仍须设备所有者在网页中明确授权。'}
 else{Write-Warning (L 'New owner-managed sharing could not be verified; keeping the existing pairing and existing permissions.' '无法验证新的所有者共享授权；保留当前配对及已有授权。')}
}
