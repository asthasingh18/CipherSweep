# Phase 4: Audit Logging, Encrypted Backups and Recovery Design

## 1. Objective

Phase 4 introduces persistent, privacy-conscious audit logging and establishes the design for encrypted backups and recovery.

The system must preserve human accountability without storing original WhatsApp messages or unnecessary personal information.

This document describes the intended architecture and implementation status of Phase 4.

## 2. Current Architecture

CipherSweep currently includes:

- WhatsApp text-export parsing.
- Regex and Microsoft Presidio PII redaction.
- Local Ollama message classification.
- Pydantic classification validation.
- Deterministic safety guardrails.
- Streamlit human-review dashboard.
- In-memory approve/reject decisions.

The audit repository now supports persistent SQLite storage of review decisions. Dashboard integration is not yet implemented.

Persistent audit storage is implemented. Hash-chain integrity verification, encrypted backups, key management and recovery are not yet implemented.

## 3. Audit Event Schema

The implemented AuditEvent schema currently contains:

| Field | Type | Description |
|---|---|---|
| event_id | UUID | Unique event identifier |
| schema_version | Integer | Audit schema version |
| timestamp | UTC datetime | Event creation timestamp |
| event_type | String | Type of audit event |
| review_reference | UUID | Opaque review reference |
| decision | Enum | approved or rejected |
| category | Enum | Classification category |
| confidence | Float | Classification confidence |
| eligible_for_review | Boolean | Safety eligibility |
| previous_event_hash | Optional string | Planned previous event integrity reference |
| event_hash | String | Planned current event integrity value |

All required fields must be validated before an event is persisted.

Only human review decisions should generate review-decision events.

An approval must never be interpreted as authorization to automatically delete a WhatsApp message.

## 4. Data Minimization and Privacy

Audit records must never contain:

- Original WhatsApp message content.
- Unredacted message previews.
- Scrubbed message previews.
- Sender names or phone numbers.
- Email addresses.
- UPI IDs.
- Bank account numbers.
- OTP values.
- Classification explanations containing message content.
- Encryption keys or passwords.

Use opaque identifiers instead of message content or personally identifying information.

Audit records should contain only the information required to establish what decision was made and when.

## 5. Threat Model

| Threat | Potential impact | Proposed mitigation |
|---|---|---|
| Unauthorized local access | Exposure of audit history | Restrict local file permissions |
| Accidental data exposure | Privacy compromise | Data minimization |
| Audit modification | Loss of accountability | Hash chaining and integrity verification |
| Audit deletion | Loss of decision history | Encrypted backups |
| Backup theft | Disclosure of stored records | Authenticated encryption |
| Encryption key loss | Permanent loss of backup access | Secure key management and recovery planning |
| Backup corruption | Unusable recovery data | Integrity verification |
| Interrupted restoration | Inconsistent application state | Staged restoration and validation |

These are planned protections, not currently implemented security guarantees.

## 6. Audit Integrity Requirements

The current audit repository implements:

- Append-only event behavior through SQLite update and delete triggers.
- Unique event identifiers.
- UTC-normalized timestamps.
- Validation of audit event fields.
- Database constraints for decisions and confidence.
- Duplicate event rejection.
- Explicit errors when audit persistence fails.

The following protections remain planned:

- Hash-chain generation and verification.
- Detection of unauthorized modification through cryptographic integrity checks.
- Trusted external integrity checkpoints or separately protected integrity keys.

SQLite triggers do not provide protection against an attacker who can directly modify or replace the database file.

If audit persistence fails, the repository raises an explicit error rather than reporting successful persistence.

## 7. Retention Policy

Retention must be configurable.

The implementation should define:

- Which audit records are retained.
- How retention limits are configured.
- How expired records are securely removed.
- How deletion is reflected in backup retention.
- How retention operations are audited.

No fixed retention period is established yet.

## 8. Backup and Recovery Design

Future backup functionality must:

- Operate locally.
- Encrypt audit data before writing backup files.
- Use authenticated encryption.
- Keep encryption keys separate from backup data.
- Verify backup integrity before restoration.
- Reject corrupted or invalid backups.
- Avoid overwriting valid data during failed restoration.
- Support recovery testing.

Encryption keys must never be hardcoded or written into application logs.

If the required encryption key is unavailable, restoration must fail safely.

## 9. Failure Handling

The future implementation must handle:

- Database connection failures.
- Disk-full conditions.
- Duplicate events.
- Invalid event data.
- Interrupted writes.
- Integrity verification failures.
- Encryption and decryption failures.
- Missing encryption keys.
- Corrupted backup files.
- Interrupted restoration.

Failures must be explicit and must not silently create false audit records or claim successful recovery.

## 10. Implementation Plan

Day 1: Audit architecture and security design.

Day 2: Implement persistent SQLite audit event storage and repository tests. Completed.

Day 3: Implement audit integrity verification and privacy tests.

Day 4: Implement encrypted local backups.

Day 5: Implement backup validation and safe recovery.

Day 6: Integration testing and security validation.

## 11. Security Limitations

CipherSweep currently provides local privacy processing, classification, human review and a persistent SQLite audit repository.

The audit repository enforces append-only behavior through SQLite triggers, but this is not tamper-proof storage.

It does not yet provide:

- Cryptographic hash-chain generation or verification.
- Protection against complete database replacement or rewriting.
- Encrypted backups.
- Backup restoration.
- Secure encryption key management.
- Dashboard integration with persistent audit decisions.

PII detection cannot guarantee complete anonymization.

Local storage does not automatically protect against malware or unauthorized access to the computer.

These limitations must remain explicit until the corresponding protections are implemented and tested.

---

Document status: Design proposal.
Implementation status: Partially implemented. Persistent SQLite audit storage is complete; hash-chain integrity, encrypted backups and recovery remain planned.
