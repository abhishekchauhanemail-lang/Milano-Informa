# Security Specification — Cosa Serve Milano

## 1. Data Invariants
1. **Default Deny**: All unmatched paths in Firestore are denied (`match /{document=**} { allow read, write: if false; }`).
2. **Verified Identity**: Write operations require an authenticated user (`request.auth != null`) with `request.auth.token.email_verified == true`.
3. **PII Isolation**: User PII (`users/{userId}/private/profile`) and quote requests (`quoteRequests/{quoteId}`) can only be read (`get`/`list`) by the owning user (`uid == request.auth.uid`) or a verified admin (`isAdmin()`).
4. **Immutable Ownership & Timestamps**: `uid` and `createdAt` cannot be altered after creation; `createdAt` and `updatedAt` must equal `request.time`.
5. **Quote State Integrity**: Users can only create `quoteRequests` in initial status `'submitted'` (`'Quote Requested'` / `'REQUESTED'`) with locked handover snapshot & Level 1 context, cannot self-escalate status to `'quoted'`, and may only transition their own `quoteRequests` from `'Quote Sent'` (`'QUOTE_SENT'`) to `'Quote Accepted'` (`'APPROVED'`), `'Quote Declined'` (`'REJECTED'`), or `'Revision Requested'` (`'REVISION_REQUESTED'`). Only verified admins can revert with proposals/pricing (`'Quote Sent'`) or mark calls completed (`'Call Completed'`).
6. **Bounded Payloads**: Every string, array (`<= 54`), and map (`<= 54`) has explicit `.size()` limits, and all document IDs match `^[a-zA-Z0-9_\-]+$`.
7. **User Directory Role & Progress Isolation**: Only verified admins (`isAdmin()`) may list `users` or assign `role: 'admin'`. Standard users can bootstrap their own `'client'` record in `users/{uid}` and update their own display identity, `currentPhase`, `completedCount`, `statusFlag`, `downloadedTemplates`, `activatedLevels`, `procedures`, and `lastUpdated` without ever changing `role`, `uid`, or `createdAt`.

## 2. "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Write**: Create `quoteRequests/q1` without `request.auth` -> `PERMISSION_DENIED`.
2. **Unverified Email Spoof**: Admin email claim with `email_verified: false` writing `publicConfig/tariffs` -> `PERMISSION_DENIED`.
3. **Cross-User PII Read**: User B reading `/users/userA` or `/users/userA/private/profile` -> `PERMISSION_DENIED`.
4. **UID Spoofing on Create**: User A creating `/users/userA/state/access` with `uid: "userB"` -> `PERMISSION_DENIED`.
5. **Shadow Field Injection**: Creating `UserAccessState` with an undeclared field `isAdmin: true` -> `PERMISSION_DENIED`.
6. **Self-Escalate Quote Status**: User A updating `quoteRequests/q1` status from `'submitted'` to `'quoted'` -> `PERMISSION_DENIED`.
7. **Unscoped List Scraping**: User B calling `list` on `/quoteRequests` without `where('uid', '==', userB)` or calling `list` on `/users` -> `PERMISSION_DENIED`.
8. **ID Poisoning**: Creating `quoteRequests/` with a 300-character invalid document ID containing `/` or spaces -> `PERMISSION_DENIED`.
9. **Resource Exhaustion (1MB String)**: Creating `QuoteRequest` with `notes.size() > 2000` -> `PERMISSION_DENIED`.
10. **Array Overflow**: Writing `UserAccessState.unlocked` or `downloadedTemplates` with 100 entries (`> 54`) -> `PERMISSION_DENIED`.
11. **Backdated Timestamp Forgery**: Creating `QuoteRequest` or `UserTrackingRecord` with client-supplied `createdAt` or `lastUpdated` different from `request.time` -> `PERMISSION_DENIED`.
12. **Self-Assigned Admin Role**: Standard user creating or updating `/users/{uid}` with `role: 'admin'` -> `PERMISSION_DENIED`.
