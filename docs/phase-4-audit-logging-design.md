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
- Streamlit human-review decisions with persistent SQLite audit integration.

The audit repository supports persistent SQLite storage of review decisions. The Streamlit dashboard now routes approve/reject decisions through an audit service, persisting metadata-only AuditEvent records before updating session state.

Persistent SQLite audit storage, SHA-256 hash-chain generation, integrity verification, initial privacy tests, encrypted local backups and validated backup restoration are implemented. Secure password storage, password recovery and encryption-key rotation are not yet implemented.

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
| previous_event_hash | Optional string | Previous persisted event hash, stored by the repository |
| event_hash | String | SHA-256 hash of canonical event data, stored by the repository |

The two hash fields are repository-managed database fields, not caller-supplied AuditEvent fields. Events are sequenced by insertion order.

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

These threats guide the implementation. SQLite triggers and hash-chain verification provide limited tamper detection, not protection against an attacker with unrestricted database-file access.

## 6. Audit Integrity Requirements

The current audit repository implements:

- Append-only event behavior through SQLite update and delete triggers.
- Unique event identifiers.
- UTC-normalized timestamps.
- Validation of audit event fields.
- Database constraints for decisions and confidence.
- Duplicate event rejection.
- Explicit errors when audit persistence fails.

The repository now implements:

- SHA-256 hash generation using canonical JSON event data.
- Previous-event hash linking in insertion order.
- Full-history integrity verification.
- Detection of modified event data, broken hash links, interior deletion and sequence changes through verification tests.
- Privacy tests checking the stored metadata schema and rejection of unexpected raw-message fields.

Still planned:

- Trusted external integrity checkpoints or separately protected integrity keys.

A hash chain cannot independently detect truncation of the final event. An attacker with full database access could also rewrite the records and recompute the entire unkeyed chain.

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

The implemented backup functionality currently provides:

- AES-256-GCM authenticated encryption.
- PBKDF2-HMAC-SHA256 key derivation with 600,000 iterations.
- A fresh random salt and nonce for each backup.
- Consistent SQLite snapshots created in memory.
- Atomic encrypted backup-file writing.
- Authenticated decryption and SQLite integrity validation.
- Passwords and derived encryption keys are not persisted by the service.

The password must be supplied again to verify a backup. Its secure storage and recovery remain the user's responsibility.

- Operate locally.
- Encrypt consistent SQLite snapshots before writing backup files.
- Use authenticated encryption.
- Derive AES-256 keys using PBKDF2-HMAC-SHA256 with 600,000 iterations. Passwords and derived keys are not stored in backup files.
- Authenticate encrypted backups and validate SQLite database integrity before restoration.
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

Day 3: Implement SHA-256 hash chaining, integrity verification and privacy tests. Completed; 17 audit tests and 146 full-suite tests passed.

Day 4: Implement encrypted local backups. Completed; AES-256-GCM, PBKDF2-HMAC-SHA256 password derivation, random salts and nonces, atomic file writing and backup verification implemented. 9 backup tests and 155 full-suite tests passed.

Day 5: Implement backup validation and safe recovery. Completed; restoration validates SQLite integrity, audit schema, append-only triggers and the complete SHA-256 hash chain before staging and atomic installation. Existing destinations are protected by default, and failed validation preserves existing data. 8 recovery tests and 163 full-suite tests passed.

Day 6: Integration testing and security validation. Completed; dashboard review decisions are persisted through AuditReviewService, backup validation checks trigger definitions and audit event schemas, and an end-to-end test verifies decision persistence, encrypted backup, restore and hash-chain integrity. The final full suite passed 170 tests.

## 11. Security Limitations

CipherSweep currently provides local privacy processing, classification, human review and a persistent SQLite audit repository with SHA-256 hash chaining and integrity verification.

The audit repository enforces append-only behavior through SQLite triggers, but this is not tamper-proof storage.

It does not yet provide:

- Protection against complete database replacement or rewriting through an independently protected integrity checkpoint or keyed integrity mechanism.
- Detection of final-event truncation without an external trusted checkpoint.
- Secure password storage, password recovery and encryption-key rotation.
- Independent trusted checkpoints or keyed integrity protection against complete database rewriting and final-event truncation.

PII detection cannot guarantee complete anonymization.

Local storage does not automatically protect against malware or unauthorized access to the computer.

These limitations must remain explicit until the corresponding protections are implemented and tested.

---

Document status: Design and implementation-status record.
Implementation status: Phase 4 Days 1 through 6 implemented and tested. Persistent SQLite audit storage, SHA-256 hash chaining, integrity verification, privacy tests, encrypted local backups, validated backup restoration and Streamlit dashboard audit integration are implemented. The final full test suite passed 170 tests. Secure password storage, password recovery, encryption-key rotation and independently protected integrity checkpoints remain outstanding.

