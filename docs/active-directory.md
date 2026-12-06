# Active Directory

winbox turns a Server VM into a single-DC Active Directory lab.
Promote, manage objects, push policy, and tear down — all from Kali.
Every CLI command has an MCP tool equivalent for AI agents.

Server-only: requires `server2022` or `server2025` profile.
Win10/Win11 can join a domain (`winbox domain join`) but cannot host the DC role.

## Quick start

```bash
winbox ad promote --domain TESTLAB.LOCAL --password SafeMode123!
winbox ad status
winbox ad user create jdoe --password P@ssw0rd1!
winbox ad group create RedTeam
winbox ad group add-member RedTeam jdoe
winbox ad gpo create 'Disable Defender'
winbox ad gpo edit 'Disable Defender' \
    --key 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender' \
    --value-name DisableAntiSpyware --type DWord --value 1
winbox ad gpo link 'Disable Defender' --target DC=TESTLAB,DC=LOCAL
winbox ad gpo gpupdate
```

## Lifecycle

| Command | Description |
|---------|-------------|
| `ad promote --domain FQDN --password PWD` | Install AD DS, promote to DC, reboot, verify |
| `ad demote --password PWD [--admin-password PWD]` | Demote back to standalone server |
| `ad status` | DC info, feature state, ADWS/DFSR/DNS services |

Promotion installs the AD DS role, creates a new forest, configures DNS,
reboots, and waits for ADWS to come online. Takes 2-5 minutes depending
on the guest OS.

## Users

| Command | Description |
|---------|-------------|
| `ad user create SAM --password PWD [--upn UPN] [--ou DN]` | Create a domain user |
| `ad user delete SAM` | Delete a domain user |
| `ad user list [--ou DN]` | List domain users |
| `ad user enable SAM` | Enable a disabled account |
| `ad user disable SAM` | Disable an account |
| `ad user reset-password SAM --password PWD` | Reset password |
| `ad user unlock SAM` | Unlock a locked-out account |

```bash
winbox ad user create svc_sql --password Str0ng! --ou 'OU=Service,DC=TESTLAB,DC=LOCAL'
winbox ad user disable svc_sql
winbox ad user reset-password svc_sql --password NewStr0ng!
winbox ad user enable svc_sql
winbox ad user unlock jdoe
```

## Groups

| Command | Description |
|---------|-------------|
| `ad group create NAME [--scope Global\|Universal\|DomainLocal] [--ou DN]` | Create a security group |
| `ad group delete NAME` | Delete a group |
| `ad group list` | List all groups |
| `ad group add-member GROUP MEMBER` | Add a user to a group |
| `ad group remove-member GROUP MEMBER` | Remove a user from a group |

```bash
winbox ad group create IT-Admins --scope Global
winbox ad group add-member IT-Admins jdoe
winbox ad group add-member 'Domain Admins' jdoe
winbox ad group list
winbox ad group remove-member IT-Admins jdoe
```

## Organizational Units

| Command | Description |
|---------|-------------|
| `ad ou create NAME [--path DN]` | Create an OU |
| `ad ou delete DN` | Delete an OU |
| `ad ou list` | List all OUs |

```bash
winbox ad ou create Servers --path DC=TESTLAB,DC=LOCAL
winbox ad ou create Workstations --path DC=TESTLAB,DC=LOCAL
winbox ad ou list
```

## Group Policy

| Command | Description |
|---------|-------------|
| `ad gpo create NAME` | Create a GPO |
| `ad gpo edit NAME --key KEY --value-name VN --type TYPE --value VAL` | Set a registry-based policy |
| `ad gpo remove NAME` | Delete a GPO |
| `ad gpo list` | List all GPOs |
| `ad gpo link NAME --target DN` | Link a GPO to an OU |
| `ad gpo gpupdate [--target COMPUTER] [--timeout SECS]` | Force a Group Policy refresh |

Supported `--type` values: `String`, `ExpandString`, `DWord`, `QWord`,
`MultiString`, `Binary`.

```bash
# Disable Windows Defender via GPO
winbox ad gpo create 'Disable Defender'
winbox ad gpo edit 'Disable Defender' \
    --key 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender' \
    --value-name DisableAntiSpyware --type DWord --value 1
winbox ad gpo link 'Disable Defender' --target DC=TESTLAB,DC=LOCAL
winbox ad gpo gpupdate

# Push policy to a specific machine
winbox ad gpo gpupdate --target WORKSTATION1
```

## DFS Namespaces

| Command | Description |
|---------|-------------|
| `ad dfs create NAMESPACE --target UNC` | Create a DFS namespace (installs feature if needed) |
| `ad dfs add-target NAMESPACE FOLDER --target UNC` | Add a folder target |
| `ad dfs delete NAMESPACE` | Remove a namespace |
| `ad dfs list` | List namespaces |

```bash
winbox ad dfs create lab-dfs --target '\\WINBOX\Data'
winbox ad dfs add-target lab-dfs shared --target '\\WINBOX\Shared'
winbox ad dfs list
```

## Computers

| Command | Description |
|---------|-------------|
| `ad computer list` | List domain-joined computers |

## MCP tools

Every command above has a matching MCP tool. The naming convention
is `ad_<object>_<action>` — for example `ad_user_create`,
`ad_gpo_gpupdate`, `ad_dfs_list`. All 29 tools accept an optional
`timeout` parameter (seconds). See [MCP Tools](mcp-tools.md) for
the full reference table.

## Teardown

```bash
winbox ad demote --password WinboxP@ss123
```

Demotion uninstalls AD DS, reboots, and returns the VM to standalone
server mode. The domain and all its objects are destroyed.
