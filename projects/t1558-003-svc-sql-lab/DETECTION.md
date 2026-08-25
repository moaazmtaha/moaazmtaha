# Detection and telemetry guidance

## Required proof telemetry

Windows Security event **4769 — A Kerberos service ticket was requested** is the authoritative proof event for this procedure. It is generated on domain controllers when the KDC receives a TGS request. Enable the **Audit Kerberos Service Ticket Operations — Success** subcategory and confirm forwarding before the test window.

The validator takes a Security-log record-ID baseline immediately before the request and accepts only a newer 4769 that matches:

- ServiceSid: the SID resolved from the exact AD identity svc_sql_lab.
- TargetUserName: the synthetic identity running the validator.
- RecordId: greater than the pre-request baseline.

This SID-based match is stronger than relying only on ServiceName formatting. Preserve the selected JSON metadata plus the original DC/SIEM event in its normal protected log store. Do not export ticket data, RequestTicketHash, ResponseTicketHash, raw event XML, memory, packet captures, or ticket-cache files for this validation.

## Relevant event IDs

| Event ID | Use in this procedure |
|---|---|
| 4769 | **Required.** TGS/service-ticket request on the DC; contains TicketEncryptionType. |
| 4768 | Informational only. A new TGT request may occur if the test session lacks a usable TGT, but it is not proof of the service-ticket action. |
| 4770 | Not expected. It represents service-ticket renewal rather than the single bounded request. |
| 4624 | Out of scope. It would require presenting the ticket to the service; this procedure deliberately stops before service access. |

Treat a missing 4769 as a failed precondition or telemetry gap. Do not compensate by accessing the service or requesting another account's ticket.

## Encryption-type interpretation

Normalize TicketEncryptionType before comparison:

| Value | Meaning | Recommended handling |
|---|---|---|
| 0x11 | AES128-CTS-HMAC-SHA1-96 | Expected |
| 0x12 | AES256-CTS-HMAC-SHA1-96 | Expected |
| 0x13 | AES128-CTS-HMAC-SHA256-128 | Expected where supported |
| 0x14 | AES256-CTS-HMAC-SHA384-192 | Expected where supported |
| 0x17 | RC4-HMAC | Alert and remediate |
| Other DES/legacy value | Alert and remediate |

On patched Windows Server 2016 and later DCs, newer 4769 versions can also expose account, service, DC, client advertised encryption types and available keys. Use those fields diagnostically when present, but keep TicketEncryptionType as the observed ticket result. Do not assume that a blank msDS-SupportedEncryptionTypes value means AES-only.

## Focused detections

### 1. Exact account control

Alert when svc_sql_lab receives RC4:

~~~yaml
title: Lab svc_sql_lab Kerberos Service Ticket Uses RC4
id: 2f19925f-d626-4b86-9fb1-b7c9a5d9b5ea
status: test
description: Detects RC4 TGS issuance for the single synthetic service account used by the bounded T1558.003 validation.
references:
  - https://attack.mitre.org/techniques/T1558/003/
  - https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos
author: Lab validation
date: 2026-08-25
tags:
  - attack.credential-access
  - attack.t1558.003
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    ServiceName: svc_sql_lab
    TicketEncryptionType: '0x17'
  condition: selection
falsepositives:
  - A documented legacy client or service dependency during an approved migration window
level: high
~~~

Field normalization differs across collectors. Some emit decimal 23 instead of 0x17. In production, prefer the known ServiceSid for the account and accept both normalized forms.

### 2. Requester fan-out and volume

Alert on a requester or client address that requests TGS tickets for an unusual count of distinct service accounts in a short window. Tune against service discovery, management tooling, SQL clusters, backup systems, and normal application startup. The bounded lab test requests exactly one SPN and should not trigger a broad fan-out threshold.

Suggested analytic dimensions:

- TargetUserName and TargetDomainName.
- IpAddress, with IPv4-mapped IPv6 normalized.
- Distinct ServiceSid or ServiceName count.
- TicketEncryptionType, especially RC4.
- TicketOptions and Status.
- Time-of-day and whether the requester normally accesses the service.

### 3. Rare target or source

Baseline 4769 by ServiceSid, requester, client address, and host role. Alert when svc_sql_lab is requested by a new identity or source, or when its volume deviates materially from the normal SQL workload. A single rare request can matter even when fan-out thresholds are not met.

### 4. Correlated tooling telemetry

Where endpoint telemetry is available, correlate abnormal 4769 activity with unexpected klist, PowerShell, directory-query, memory-access, or credential-tool process activity. Do not require LSASS access for the alert: a standards-based TGS request alone can be relevant when requester, source, target, or encryption type is anomalous.

## Validation checklist

- [ ] DC audit subcategory is enabled for Success.
- [ ] 4769 reaches the SIEM within the agreed latency.
- [ ] ServiceSid resolves to svc_sql_lab.
- [ ] Requester and client source match the synthetic test session.
- [ ] TicketEncryptionType is parsed and decoded.
- [ ] RC4 produces a control-gap alert.
- [ ] AES produces the expected low-severity validation record without suppressing anomaly logic.
- [ ] No raw tickets, ticket hashes, credentials, memory, or packet captures are collected.
- [ ] DC and SIEM logs are retained; no logs are cleared during cleanup.

## References

- [Microsoft Event 4769 documentation](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [Microsoft Event 4768 documentation](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [Microsoft Event 4770 documentation](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4770)
- [MITRE detection strategy DET0157](https://attack.mitre.org/detectionstrategies/DET0157/)
