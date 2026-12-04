# Enable a domain user account.
# Params: {sam}
Enable-ADAccount -Identity '{sam}' -Server localhost -ErrorAction Stop
