# Bundled rules

Original Sigma rules written for this repository (MIT licensed). They follow the
[Sigma specification](https://github.com/SigmaHQ/sigma-specification) and run unchanged in other
Sigma tools. Point `sigma-evtx` at the [SigmaHQ](https://github.com/SigmaHQ/sigma) repository for
thousands more.

Regenerate this page with `python scripts/gen_docs.py`.

## Detection rules

| Level | Title | Log source | ATT&CK | File |
|---|---|---|---|---|
| critical | LSASS Dump via comsvcs.dll MiniDump | Sysmon 1, Security 4688 | T1003.001 | [proc_creation_comsvcs_minidump.yml](../rules/windows/process_creation/proc_creation_comsvcs_minidump.yml) |
| critical | Shadow Copies Deleted | Sysmon 1, Security 4688 | T1490 | [proc_creation_shadow_copy_delete.yml](../rules/windows/process_creation/proc_creation_shadow_copy_delete.yml) |
| high | AMSI Bypass Attempt in PowerShell Script Block | PowerShell 4104 | T1562.001 | [posh_ps_amsi_bypass.yml](../rules/windows/powershell/powershell_script/posh_ps_amsi_bypass.yml) |
| high | Encoded PowerShell Command Contains a Download Cradle | Sysmon 1, Security 4688 | T1059.001, T1105 | [proc_creation_powershell_encoded_iex.yml](../rules/windows/process_creation/proc_creation_powershell_encoded_iex.yml) |
| high | NTDS.dit Copy via ntdsutil IFM | Sysmon 1, Security 4688 | T1003.003 | [proc_creation_ntdsutil_ifm.yml](../rules/windows/process_creation/proc_creation_ntdsutil_ifm.yml) |
| high | Office Application Spawns a Shell | Sysmon 1, Security 4688 | T1566.001, T1204.002 | [proc_creation_office_spawns_shell.yml](../rules/windows/process_creation/proc_creation_office_spawns_shell.yml) |
| high | PowerShell Download Cradle in Script Block | PowerShell 4104 | T1059.001, T1105 | [posh_ps_download_cradle.yml](../rules/windows/powershell/powershell_script/posh_ps_download_cradle.yml) |
| high | Run Key Points at a User-Writable or Script Path | Sysmon 13 | T1547.001 | [registry_set_run_key_persistence.yml](../rules/windows/registry/registry_set_run_key_persistence.yml) |
| high | Security Audit Log Cleared | Security | T1070.001 | [win_security_audit_log_cleared.yml](../rules/windows/builtin/security/win_security_audit_log_cleared.yml) |
| high | Service Installed That Runs a Shell or Lives in a Writable Path | System | T1569.002, T1543.003 | [win_system_suspicious_service_install.yml](../rules/windows/builtin/system/win_system_suspicious_service_install.yml) |
| high | Suspicious Process Access to LSASS | Sysmon 10 | T1003.001 | [proc_access_lsass_suspicious_access.yml](../rules/windows/process_access/proc_access_lsass_suspicious_access.yml) |
| medium | DNS Query for Paste Site or Tunnelling Service | Sysmon 22 | T1102, T1572 | [dns_query_paste_and_tunnel_services.yml](../rules/windows/dns_query/dns_query_paste_and_tunnel_services.yml) |
| medium | Member Added to a Privileged Group | Security | T1098 | [win_security_added_to_privileged_group.yml](../rules/windows/builtin/security/win_security_added_to_privileged_group.yml) |
| medium | PowerShell Connects to a Public IP Address | Sysmon 3 | T1071.001, T1059.001 | [net_connection_powershell_public_ip.yml](../rules/windows/network_connection/net_connection_powershell_public_ip.yml) |
| medium | PowerShell With Encoded Command | Sysmon 1, Security 4688 | T1059.001, T1027 | [proc_creation_powershell_encoded_command.yml](../rules/windows/process_creation/proc_creation_powershell_encoded_command.yml) |
| low | Discovery - Domain Admins Group Lookup | Sysmon 1, Security 4688 | T1069.002 | [proc_creation_recon_domain_admins.yml](../rules/windows/process_creation/proc_creation_recon_domain_admins.yml) |
| low | Discovery - nltest Domain Trust or DC Lookup | Sysmon 1, Security 4688 | T1482 | [proc_creation_recon_nltest.yml](../rules/windows/process_creation/proc_creation_recon_nltest.yml) |
| low | Discovery - whoami Execution | Sysmon 1, Security 4688 | T1033 | [proc_creation_recon_whoami.yml](../rules/windows/process_creation/proc_creation_recon_whoami.yml) |
| low | Kerberos Service Ticket Requested With RC4 | Security | T1558.003 | [win_security_kerberos_rc4_ticket.yml](../rules/windows/builtin/security/win_security_kerberos_rc4_ticket.yml) |
| low | Local or Domain User Account Created | Security | T1136 | [win_security_user_created.yml](../rules/windows/builtin/security/win_security_user_created.yml) |
| informational | Failed Logon | Security | T1110 | [win_security_failed_logon.yml](../rules/windows/builtin/security/win_security_failed_logon.yml) |
| informational | Successful Network Logon | Security | T1078 | [win_security_network_logon.yml](../rules/windows/builtin/security/win_security_network_logon.yml) |

## Correlation rules

| Level | Title | Type | Rules | Group by | Window | File |
|---|---|---|---|---|---|---|
| high | New Account Added to a Privileged Group | `temporal_ordered` | `user_created`, `added_to_privileged_group` | account_sid | 15 min | [corr_backdoor_account.yml](../rules/correlations/corr_backdoor_account.yml) |
| medium | Discovery Burst - Several Recon Commands in a Short Time | `temporal` | `recon_whoami`, `recon_domain_admins`, `recon_nltest` | Computer, User | 5 min | [corr_discovery_burst.yml](../rules/correlations/corr_discovery_burst.yml) |
| high | Kerberoasting - RC4 Tickets for Many SPNs | `value_count` | `kerberos_rc4_service_ticket` | IpAddress | 5 min | [corr_kerberoasting.yml](../rules/correlations/corr_kerberoasting.yml) |
| high | Password Spray From One Source | `value_count` | `failed_logon` | IpAddress | 10 min | [corr_password_spray.yml](../rules/correlations/corr_password_spray.yml) |
| critical | Password Spray Followed by a Successful Logon | `temporal_ordered` | `password_spray`, `network_logon` | IpAddress | 30 min | [corr_spray_then_success.yml](../rules/correlations/corr_spray_then_success.yml) |

## Filters

| Title | Applies to | File |
|---|---|---|
| Ignore SCCM Client Running Encoded PowerShell | PowerShell With Encoded Command | [filter_sccm_encoded_powershell.yml](../rules/filters/filter_sccm_encoded_powershell.yml) |
