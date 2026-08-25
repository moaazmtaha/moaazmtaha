# gMSA and AES remediation guidance

Use change control and service-owner testing. The commands below are templates for the synthetic lab; replace only host, domain, group, and SPN placeholders. Never paste, export, or commit passwords, tickets, key material, or evidence.

## Preferred end state

- The SQL service runs as a dedicated group Managed Service Account (gMSA).
- The service account advertises AES128 and AES256 support.
- Its password is managed and rotated automatically.
- Each SPN is unique and assigned only to the identity actually running the service.
- Clients, service hosts, and DCs allow AES.
- Event 4769 shows AES for the service after cutover.
- RC4 is removed only after audit data confirms no remaining dependency.

A gMSA reduces static-password exposure, but it is not a substitute for least privilege. Restrict logon rights, host retrieval permission, service ACLs, delegation, group membership, and network access.

## Option A — migrate svc_sql_lab to a gMSA

### 1. Inventory without collecting secrets

Record:

- The exact SQL service instances and host group.
- Current SPNs on svc_sql_lab.
- Service logon rights and local/service ACLs.
- Delegation settings, group memberships, database permissions, and scheduled dependencies.
- Current 4769 encryption types and requesting clients.
- Rollback owner and maintenance window.

Do not retrieve the existing password or export tickets.

### 2. Confirm prerequisites

- AD schema and domain functional level support gMSA.
- A KDS root key already exists and has replicated. Do not create a second key merely for this test.
- Every approved SQL host is in a dedicated group allowed to retrieve the managed password.
- DNS, time synchronization, SPN ownership, and AES policy are healthy.
- The SQL/application version supports running under a gMSA.

### 3. Create the account without moving SPNs yet

Example:

~~~powershell
New-ADServiceAccount -Name 'gmsa_sql_lab' -DNSHostName 'sql01.lab.example' -PrincipalsAllowedToRetrieveManagedPassword 'SQL-Lab-Hosts' -KerberosEncryptionType AES128,AES256

Set-ADServiceAccount -Identity 'gmsa_sql_lab' -KerberosEncryptionType AES128,AES256
~~~

On each approved host:

~~~powershell
Install-ADServiceAccount -Identity 'gmsa_sql_lab'
Test-ADServiceAccount -Identity 'gmsa_sql_lab'
~~~

A successful Test-ADServiceAccount result confirms local retrieval/configuration; it does not prove that the application, SPNs, or permissions are correct.

### 4. Perform an atomic service/SPN cutover

Within the approved outage or failover window:

1. Stop or drain the relevant service instance.
2. Snapshot the current service identity, SPN list, ACLs, and rollback steps.
3. Remove only the pre-approved SQL SPNs from svc_sql_lab.
4. Add those same SPNs to gmsa_sql_lab.
5. Configure the service to run as DOMAIN\gmsa_sql_lab$ using the application's supported service-account workflow. A gMSA does not use an operator-managed password.
6. Reapply only required local, database, certificate-key, file, and service permissions.
7. Start the service and validate health, Kerberos authentication, and authorization.

Example SPN transfer shape:

~~~powershell
$approvedSpns = @(
  'MSSQLSvc/sql01.lab.example:1433'
)

Set-ADUser -Identity 'svc_sql_lab' -ServicePrincipalNames @{ Remove = $approvedSpns }
Set-ADServiceAccount -Identity 'gmsa_sql_lab' -ServicePrincipalNames @{ Add = $approvedSpns }
~~~

Do not use wildcard SPN removal or bulk directory rewrites. Verify uniqueness with the standard AD SPN tooling before and after cutover.

### 5. Validate the new state

Open a fresh dedicated test logon session and request one pre-approved SQL SPN. Confirm:

- Event 4769 ServiceSid belongs to gmsa_sql_lab$.
- TicketEncryptionType is AES.
- Expected SQL clients authenticate successfully.
- NTLM fallback, duplicate-SPN, KDC, service-control, and application errors do not increase.
- SIEM rules treat the gMSA name/SID correctly.

The supplied validator is intentionally pinned to svc_sql_lab and must **not** be edited to target the gMSA during the original bounded test. Create a separately reviewed allowlisted validation for the post-migration identity.

### 6. Retire the legacy identity

After the rollback window:

- Disable interactive and network logon not required for rollback.
- Remove service logon rights, SPNs, delegation, group memberships, secrets in deployment systems, and application ACLs.
- Rotate the legacy synthetic password through the approved directory workflow to invalidate old key material; never transmit or commit it.
- Disable, monitor, and retire svc_sql_lab under the lab's account-lifecycle policy.
- Preserve change and validation telemetry.

Do not delete the old account immediately if that would make rollback or forensic correlation unsafe.

## Option B — retain svc_sql_lab but require AES

Use this only when the application cannot yet support gMSA.

### 1. Verify compatibility

Confirm all DCs, clients, service hosts, libraries, appliances, and policy settings support AES. Inventory 4769 RC4 use first. A domain-wide RC4 disable without dependency analysis can cause outages.

### 2. Set explicit account support

~~~powershell
Set-ADUser -Identity 'svc_sql_lab' -KerberosEncryptionType AES128,AES256

Get-ADUser -Identity 'svc_sql_lab' -Properties 'msDS-SupportedEncryptionTypes' |
  Select-Object SamAccountName, msDS-SupportedEncryptionTypes
~~~

AES128 plus AES256 corresponds to the account encryption flags represented by 0x18. Prefer the typed KerberosEncryptionType parameter rather than raw attribute replacement.

### 3. Generate current AES keys

After enabling AES support, rotate the account password through the approved lab password-management workflow on a modern DC. This is required for older accounts that do not yet have usable AES keys. Use a long, randomly generated service password held only by the authorized secret-management system. Do not reveal it in a terminal transcript, ticket, repository, or chat.

Restart or reauthenticate dependent services during the approved window so old sessions do not mask the result.

### 4. Verify and then constrain RC4

Repeat the single-SPN validation from a fresh test session. Require an AES TicketEncryptionType in 4769. Monitor for KDC failures and NTLM fallback.

Only after the observation window is clean should the team remove RC4 from applicable Kerberos policy. Stage the change from the service account and hosts outward; avoid an untested forest-wide change. Maintain a documented, expiring exception for any legacy dependency rather than silently restoring broad RC4 support.

## Detection after remediation

Continue monitoring:

- 4769 with RC4 for the legacy account, new gMSA, or SQL SPNs.
- Blank or changed msDS-SupportedEncryptionTypes on service identities.
- SPN additions, removals, duplicates, or transfers outside change windows.
- Unexpected password changes, gMSA retrieval-group changes, delegation changes, or new logon rights.
- NTLM fallback and KDC errors after AES enforcement.
- Requests for the retired ServiceSid.

## Rollback

If the service fails during the approved migration window:

1. Preserve service, DC, and SIEM telemetry.
2. Stop or drain the affected service.
3. Reverse only the documented SPN transfer.
4. Restore the recorded service identity and required ACLs.
5. Start the service and verify health.
6. Keep AES enabled where compatible; if a temporary RC4 exception is unavoidable, scope it narrowly to the identified dependency, assign an owner and expiry, and monitor every use.
7. Schedule a new validation window. Do not broaden the original T1558.003 test.

## References

- [Microsoft Group Managed Service Accounts overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview)
- [Microsoft Manage Group Managed Service Accounts](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/manage-group-managed-service-accounts)
- [Microsoft Set-ADUser](https://learn.microsoft.com/en-us/powershell/module/activedirectory/set-aduser?view=windowsserver2025-ps)
- [Microsoft Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
