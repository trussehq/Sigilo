# 6. Directory API

The directory knows users: it maps the host's users to Sigilo `user_id`s and serves their identity keys, device credentials and KeyPackages. It knows nothing about groups, queues or mailboxes beyond the `mailbox_id` inside each KeyPackage.

## 6.1 Transport and authentication

- HTTPS with JSON bodies. Binary values (keys, credentials, KeyPackages) are the TLS encoding of the structure, in base64url without padding.
- Every request carries the host's JWT: `Authorization: Bearer <jwt>`. The directory checks it against the host's JWKS (OIDC discovery) and the configured audience. Its `sub` is the **host subject**.
- The directory and the delivery service never share a database, credentials or logs. The delivery service doesn't accept these JWTs.

## 6.2 Registering

`POST /v0/register` → `{ "user_id": "<16 bytes>" }`

Idempotent: the same host subject always gets the same `user_id`. The `user_id` is random; nothing about the host subject can be derived from it.

## 6.3 Identity key

`PUT /v0/me/identity` with `{ "identity_key": "<SignaturePublicKey>" }`

- The first call sets the user's identity key.
- Replacing it needs `"replace": true`. The directory then serves the new key with `"identity_changed_at"`, and contacts' clients show the change as a security warning (01, section 1.2). It is what happens when a user loses every device and the recovery key. A replacement needs a recent, strong login: the host's JWT MUST have an `auth_time` at most 10 minutes old and an `amr` with a second factor (`mfa` by default; the operator sets the accepted values). Otherwise whoever steals a session could become that user for all their contacts.

## 6.4 Devices

| Method and path | Body | What it does |
| --- | --- | --- |
| `POST /v0/me/devices` | `{ "credential": "<SigiloDeviceCredential>", "device_signature_key": "<SignaturePublicKey>", "host_device": "<optional>" }` | Registers a device. The credential doesn't carry the device's signature key (01, section 1.3), so it is sent next to it. The directory checks the signature over both (01, section 1.3), that `user_id` is the caller's, that `identity_key` is the user's current one, and that `issued_at` isn't more than 5 minutes ahead of its clock (a later one would escape a host removal, section 6.8). `host_device` is the host's own name for the device, so the host can remove it later (section 6.8) |
| `POST /v0/me/revocations` | `{ "revocation": "<DeviceRevocationTBS>", "signature": "..." }` | Revokes a device (01, section 1.6) |
| `GET /v0/users/{user_id}/devices` | — | Returns `identity_key`, `identity_changed_at`, every device credential and every revocation. Subject to the `fetch_keys` policy (section 6.7) |
| `GET /v0/lookup?subject=<host subject>` | — | Returns the `user_id` of a host user. Subject to the `fetch_keys` policy |

The directory can store a forged credential only if it forges an Ed25519 signature: clients check every credential against the identity key they pinned, not against the directory's word.

## 6.5 KeyPackages

`PUT /v0/me/devices/{device_id}/key-packages` with `{ "one_time": ["<KeyPackage>", ...], "last_resort": "<KeyPackage>" }`

- Each KeyPackage MUST carry the device's registered credential and a `sigilo_mailbox` extension (04, section 4.2). The directory checks the KeyPackage's signature and that its credential matches a registered, non-revoked device of the caller.
- The `init_key` and the leaf's `encryption_key` MUST be X-Wing public keys of exactly 1216 bytes. The directory refuses any other length, and a client refuses such a KeyPackage before it adds anyone with it: the HPKE library used in v0 panics on a shorter key, so one hostile KeyPackage could otherwise crash whoever encrypts to it.
- A new `last_resort` replaces the previous one. One-time KeyPackages add to the stock.
- `GET /v0/me/devices/{device_id}/key-packages/count` tells the device how many one-time KeyPackages are left, so it refills before they run out.

## 6.6 Claiming KeyPackages

`POST /v0/users/{user_id}/key-packages/claim` → `{ "key_packages": ["<KeyPackage>", ...] }`

- One KeyPackage per non-revoked, non-removed device of the user. Each one-time KeyPackage is handed out once and then deleted. When a device has none left, the directory hands out its `last_resort` KeyPackage. It never hands out one outside the window of 04, section 4.5; a device without a usable one is left out of the answer, and its devices refill before that happens.
- Subject to the `fetch_keys` policy, except when the caller claims their own user's KeyPackages.
- **Exhaustion.** Claims are rate-limited per requester. The requester is authenticated here, so the limit doesn't need anonymous tokens.
- **What this reveals.** Each claim tells the directory "this host user fetched that one's keys": at first contact, and each time a user adds another to a group, though not which group. The directory SHOULD keep only the counters the rate limit needs, not a log of claims.

## 6.7 Policy webhook

The host decides who may contact whom. Without a webhook, everyone may.

```
POST <host policy URL>
Sigilo-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256 over "t.<body>">

{ "action": "fetch_keys" | "issue_tokens",
  "requester": "<host subject>",
  "target": "<host subject>" }       // absent for issue_tokens

→ 200 { "allow": true | false, "quota": <integer, issue_tokens only> }
```

- The HMAC key is shared between the directory and the host. The host MUST reject a signature older than 5 minutes.
- If the webhook doesn't answer within the configured timeout, the directory denies.
- The same webhook answers `issue_tokens` for the token issuer (07, section 7.3), which signs the request the same way and sends no `target`.
- The host only ever sees its own subjects. It never sees `user_id`s, devices or keys.

## 6.8 Host removals

- The host removes a user, or one device, with `POST /v0/host/removals` and `{ "subject": "<host subject>", "host_device": "<optional>" }`, signed with the same HMAC key and header as the policy webhook (section 6.7), in the other direction. The directory signs a `HostRemovalTBS` (01, section 1.6) with `removed_at` set to now and `device_id` set to the device registered with that `host_device`, or all zeros.
- `GET /v0/host-removal-key` returns the public key. A client creating a group puts it in the policy (04, section 4.3).
- `GET /v0/removals?after=<n>` returns `{ "removals": [{ "n": <integer>, "removal": "<HostRemovalTBS>", "signature": "..." }] }`, the same list for every caller. Clients read it when they connect and every few minutes.
- A removed user's devices are no longer served, and the user's identity key can't register new devices with an `issued_at` before `removed_at`.

## 6.9 Open questions

1. Key transparency (architecture, section 17) will make the device list auditable. Until then, a malicious directory can hide a device or a revocation from a contact, though it can't forge one.
2. Whether `GET /v0/users/{user_id}/devices` should need its own policy action, separate from claiming KeyPackages.
3. A credential with `issued_at` far in the future escapes a host removal (section 6.8). The directory bounds it; a group can't, because commit validity can't depend on a clock (04, section 4.5).

## 6.10 Token keys

`GET /v0/token-keys` is there only if the directory is configured with the token issuer's URL. It returns the issuer's own `GET /v0/token-keys` answer (07, section 7.3), cached for a minute, to anyone and without a login, so every client sees the same list (07, section 7.5). If the issuer doesn't answer, it serves the last list it got.
