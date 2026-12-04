# Disable a domain user account.
# Params: {sam}
Disable-ADAccount -Identity '{sam}' -Server localhost -ErrorAction Stop
