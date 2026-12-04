# Unlock a domain user account.
# Params: {sam}
Unlock-ADAccount -Identity '{sam}' -Server localhost -ErrorAction Stop
