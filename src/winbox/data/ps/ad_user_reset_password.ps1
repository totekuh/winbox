# Reset password for a domain user account.
# Params: {sam}, {pass_b64}
$b = [Convert]::FromBase64String('{pass_b64}')
$p = [Text.Encoding]::UTF8.GetString($b)
$sp = ConvertTo-SecureString $p -AsPlainText -Force
Set-ADAccountPassword -Identity '{sam}' -NewPassword $sp -Server localhost -Reset -ErrorAction Stop
