# Bounded ATT&CK T1558.003 validation — svc_sql_lab

This standalone lab procedure validates one narrow behavior: a synthetic domain user requests one Kerberos service ticket for an SPN already owned by **svc_sql_lab**, and a domain controller records the corresponding Windows Security event 4769 and ticket encryption type.

It deliberately does **not** extract or export a ticket, request tickets for any other account, enumerate all SPN-bearing users, connect to the target service, crack hashes, reuse authentication material, establish persistence, evade monitoring, clear logs, or transmit evidence. Run it only in the disposable, egress-disabled laboratory described in the authorization.

## Hard boundaries

| Control | Enforced behavior |
|---|---|
| Account scope | The script contains a hard-coded, single-entry allowlist: svc_sql_lab. |
| SPN scope | The operator supplies one SPN; the script refuses it unless that exact SPN is present on svc_sql_lab. |
| Directory access | One identity lookup by exact sAMAccountName; no directory-wide SPN search. |
| Ticket action | Exactly one native klist.exe get request for the validated SPN. |
| Proof | A post-baseline DC event 4769 must match both svc_sql_lab's SID and the current requester. |
| Evidence | Selected event metadata is written locally as JSON. Raw event XML, ticket bytes, ticket hashes, command output, and credentials are not saved. |
| Service use | None. A 4624 event on the service host is outside scope because this procedure never presents the ticket to the service. |
| Cleanup | No AD object is modified. End the dedicated logon session after evidence collection; never clear DC logs. |

## Preconditions

- A Windows lab client joined to the synthetic domain, with the ActiveDirectory PowerShell module and klist.exe.
- An existing TGT for the current synthetic test identity.
- Read access to the exact AD object svc_sql_lab and remote Security-log read access on the named domain controller.
- The target SPN is already registered on svc_sql_lab. The procedure never creates, moves, or deletes SPNs.
- On the DC, **Audit Kerberos Service Ticket Operations — Success** is enabled. Event 4769 is emitted only on domain controllers.
- The service owner and detection engineer are observing the agreed test window. Use a dedicated test logon session so ticket-cache cleanup does not affect unrelated work.

Check the audit subcategory on the DC before the window:

~~~powershell
auditpol.exe /get /subcategory:"Kerberos Service Ticket Operations"
~~~

## Execute

Use one explicit domain controller and one explicit SPN belonging to svc_sql_lab:

~~~powershell
$params = @{
  DomainController = 'dc01.lab.example'
  ServicePrincipalName = 'MSSQLSvc/sql01.lab.example:1433'
}
.\Invoke-T1558003Validation.ps1 @params
~~~

The script captures the latest Security-log record ID before the request, validates the AD account and SPN, executes one klist get, then polls only newer event 4769 records. It correlates on:

1. Event ID 4769.
2. ServiceSid equal to the SID retrieved for svc_sql_lab.
3. TargetUserName equal to the identity that launched the request.
4. A record ID greater than the pre-request baseline.

The evidence file contains the decoded ticket encryption type. Common values are:

| Event value | Meaning | Control result |
|---|---|---|
| 0x11 | AES128-CTS-HMAC-SHA1-96 | PASS |
| 0x12 | AES256-CTS-HMAC-SHA1-96 | PASS |
| 0x13 | AES128-CTS-HMAC-SHA256-128 | PASS |
| 0x14 | AES256-CTS-HMAC-SHA384-192 | PASS |
| 0x17 | RC4-HMAC | CONTROL_GAP |
| Other | Unexpected or legacy type | CONTROL_GAP |

## Proof condition and stop conditions

**Proof is complete** when the one allowlisted request succeeds and the script writes one correlated 4769 metadata record with a decoded encryption type. The validation result is PASS only for an AES type. A correlated RC4 or other non-AES ticket is still preserved as evidence that the request occurred, but it is reported as CONTROL_GAP.

Stop immediately if any of these occurs:

- svc_sql_lab cannot be resolved by exact identity.
- The supplied SPN is absent from svc_sql_lab.
- The account SID, current requester, DC, or audit subcategory is ambiguous.
- klist returns a failure.
- No correlated 4769 appears within the bounded wait period.
- A request would require a second account, ticket extraction, service access, credential entry, or disabling telemetry.

Do not broaden the lookup or request another ticket to troubleshoot during the same run. Preserve the error and DC telemetry, correct the precondition, and schedule a new window.

## Evidence

By default, selected metadata is saved under:

~~~text
C:\ProgramData\ThreatSim\T1558.003\evidence\
~~~

The repository ignores evidence, EVTX, kirbi, ccache, hash, and capture artifacts. Do not commit lab telemetry. Preserve the DC Security log and SIEM ingestion; the script never clears either.

Expected evidence fields include the account/SPN allowlist decision, requester, DC, request time, event record ID/time, ServiceSid, ServiceName, TicketEncryptionType, decoded type, client address, ticket options, account encryption flags, and PASS or CONTROL_GAP.

## Cleanup

1. Confirm the JSON evidence file and SIEM/DC event 4769 are retained under the lab evidence policy.
2. End the dedicated synthetic test logon session. This naturally discards its ticket cache when the session terminates.
3. If policy requires immediate cache removal, run klist purge **only inside that dedicated session** after evidence is secured. It clears every ticket in that logon session, so never run it in a shared or administrative session.
4. Do not clear the domain controller Security log, delete the correlated event, alter svc_sql_lab, or remove its SPN as cleanup.
5. Remove transient local script copies if required; retain this source and the selected evidence metadata.

See [DETECTION.md](DETECTION.md) for Event ID guidance and [REMEDIATION.md](REMEDIATION.md) for gMSA/AES migration.

## References

- [MITRE ATT&CK T1558.003 — Kerberoasting](https://attack.mitre.org/techniques/T1558/003/)
- [MITRE detection strategy DET0157](https://attack.mitre.org/detectionstrategies/DET0157/)
- [Microsoft: Event 4769 — A Kerberos service ticket was requested](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [Microsoft: Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [Microsoft: Group Managed Service Accounts overview](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview)
- [Microsoft: Set-ADUser KerberosEncryptionType](https://learn.microsoft.com/en-us/powershell/module/activedirectory/set-aduser?view=windowsserver2025-ps)
