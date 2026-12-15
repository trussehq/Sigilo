# 7. Anonymous tokens

Creating a queue, a mailbox, an attachment or a backup box, and knocking on a queue (05, 09), costs one anonymous token. The token issuer knows who asked for tokens; the delivery service knows where each one was spent. Blind signatures keep the two from being linked.

Sigilo uses Privacy Pass as specified in [RFC 9576](https://www.rfc-editor.org/rfc/rfc9576.html) (architecture), [RFC 9577](https://www.rfc-editor.org/rfc/rfc9577.html) (challenges and tokens) and [RFC 9578](https://www.rfc-editor.org/rfc/rfc9578.html) (issuance), with token type `0x0002`: blind RSA with a 2048-bit key, publicly verifiable.

## 7.1 Roles

| Privacy Pass role | In Sigilo |
| --- | --- |
| Client | The device's SDK |
| Attester and Issuer (joint) | The **token issuer**: it authenticates the user with the host's JWT and counts their tokens |
| Origin | The **delivery service**: it verifies and spends tokens |

The token type is publicly verifiable, so the delivery service needs only the issuer's public key: the two services still share no secret, as the architecture requires.

## 7.2 The fixed challenge

Tokens don't depend on a challenge from the delivery service, so clients can fetch them ahead of time:

```
TokenChallenge {
  token_type         = 0x0002,
  issuer_name        = <the issuer's configured name>,
  redemption_context = "",                       // empty: not bound to a session
  origin_info        = <the delivery service's configured name>,
}
challenge_digest = SHA-256(TokenChallenge)
```

## 7.3 Issuance

`POST /v0/tokens` on the token issuer, with the host's JWT:

```
{ "token_requests": ["<TokenRequest>", ...] }     // RFC 9578, section 6.1; at most 32
→ { "token_responses": ["<TokenResponse>", ...] }
```

- The issuer counts tokens per host subject and period, and refuses past the quota. The quota comes from the configuration or from the `issue_tokens` policy (06, section 6.7).
- The issuer stores only those counters (database A). It doesn't store blinded messages or signatures.
- The issuer's public keys are published at `GET /v0/token-keys`, with their `token_key_id` and validity:

  ```
  { "keys": [ { "token_key_id": "<base64url, 32 bytes>",
                "public_key": "<base64url, DER SubjectPublicKeyInfo of RFC 9578, section 6.5>",
                "not_before": <seconds>, "not_after": <seconds> } ] }
  ```

  `token_key_id` is the SHA-256 of that `SubjectPublicKeyInfo`, so a client MUST refuse a key whose ID isn't the one it computes, and one whose encoding isn't exactly the one RFC 9578 gives (the same key could otherwise have two IDs). It lists the keys whose `not_after` hasn't passed. The issuer signs only with a key that is valid now, picked by the last byte of `token_key_id` in the request (RFC 9578, section 6.1).
- Errors: 401 without a valid JWT, 422 for a request that doesn't parse or names no key it signs with, 429 when the subject's quota for the period is used up. The quota is taken in one statement before anything is signed, so a refused call costs nothing.

## 7.4 Redemption

The `token` field of `CreateQueue`, `CreateMailbox`, `CreateAttachment`, `Knock` (05) or `CreateBox` (09) holds a `Token` (RFC 9577, section 2.2). The delivery service:

1. checks that `token_type` is `0x0002` and `challenge_digest` is the one of section 7.2;
2. verifies `authenticator` with the issuer key named by `token_key_id`, among the current and the previous one;
3. checks that `nonce` isn't in the spent set of that key, and adds it in the same transaction that creates the resource: a request that fails for another reason (an ID that is taken, say) leaves the token unspent.

An invalid, forged, already spent or missing token all get the same answer, `bad_token`.

When an issuer key retires, its spent set is deleted with it.

## 7.5 What keeps tokens unlinkable

Blind signatures hide which issuance produced which token. The rest is up to how clients use them:

- **Timing.** Clients fetch tokens in batches and spend them later, never right after fetching. Otherwise "user X asked for a token at 10:02 and a queue was created at 10:02" links them. The SDK keeps a token in its wallet for an hour (configurable) before it spends it, and tells the application with `NoToken` when the delivery service wants a token and the wallet has none old enough, so the application fetches them well ahead of need, when the user signs in or in the background.
- **Network address.** If the same IP address talks to both services, an operator who runs both can match them. The hardened mode (architecture, section 13) goes through a relay.
- **Key consistency.** An issuer could give each user a different key and recognize them when they spend. Clients MUST check that the key they were given is one published at `/v0/token-keys`. To check that the set is the same for everyone, the directory mirrors it (06, section 6.10): it asks the issuer for the list without a login, so it can't tell the users apart, and serves the same list to everybody. A client reads the keys from the directory, not from the issuer, and a token the issuer signs with any other key doesn't unblind. This keeps the issuer from singling out one user while the directory serves everyone alike. It doesn't help if the issuer and the directory agree to deceive one user, and in a normal deployment the host runs both; that needs a party that neither controls (RFC 9576 suggests a consistency service or a key published in a transparency log) **[open]**.

## 7.6 Not here yet

The delivery service has no object storage of its own to sign the URLs of attachments and backup entries with: it takes one behind the `ObjectStore` interface, and the programs start without it, so `CreateAttachment` and the requests of a box answer `not_found` until an operator plugs one in. The repository has no implementation for an S3-compatible store yet.

The services read what changes while they run. The delivery service reads the issuer's keys (or the directory's mirror of them) again every ten minutes and, when one retires, stops accepting it and deletes its spent set. The issuer and the directory read the host's signing keys again at the same pace, found through the host's OIDC discovery or a given URL. A JWT signed with a key that appeared since the last read is refused until the next one.

## 7.7 Open questions

1. Key consistency against an issuer and a directory that agree to deceive a user (section 7.5).
2. Batched issuance with one request per batch, which a draft of the IETF Privacy Pass group defines, instead of one `TokenRequest` per token.
3. Rate-limited issuance, from a draft of the same group, if per-user quotas must hold across several issuers.
