# CipherSweep – Phase 2 Classification Design

## 1. Objective
Classify WhatsApp messages locally using an AI model. Classification must never independently authorize message deletion.

## 2. Message Categories
- Keep: Personal, important, or useful messages.
- Expired_Utility: Expired OTPs, outdated delivery updates, and temporary notifications.
- Social_Noise: Unnecessary forwarded messages, repetitive group messages, and casual clutter.
- Spam: Unsolicited promotional messages, suspicious links, and unwanted advertisements.

## 3. Classification Output
Every classification must contain:
- category: One of the four supported categories.
- confidence: A numeric value between 0.0 and 1.0.
- reason: A short explanation for the classification.
- recommend_delete: A boolean cleanup recommendation.

The AI recommendation is advisory only. It is never an execution command.

## 4. Confidence Policy
- Minimum review eligibility confidence: 0.85.
- Confidence below 0.85: Do not stage for cleanup.
- Confidence is not a guarantee of correctness.
- Human approval is mandatory for every cleanup action.

## 5. Deterministic Safety Rules
The following messages must be protected from cleanup recommendations:
- Messages from protected/VIP contacts.
- Messages in pinned conversations.
- Messages containing critical terms such as invoice, receipt, agreement, exam, admission, or urgent.
- Recent OTP and authentication messages.
- Messages containing important attachments or records.

Deterministic safety rules always override AI output.

## 6. Privacy Boundary
- Run the existing privacy pipeline before classification.
- Send only scrubbed message text to the local AI model.
- Never send original message text or raw personal metadata to the model.
- Keep original message data local.
- If redaction fails, classification must not proceed.

## 7. Failure Handling
- Invalid or malformed AI output must be rejected.
- Missing required fields must be rejected.
- Confidence outside 0.0–1.0 must be rejected.
- Uncertain classifications must not be staged.
- Any unexpected classification error must fail closed.

## 8. Deletion Policy
CipherSweep must never automatically delete messages.
A future review interface will require explicit human approval before any action.
