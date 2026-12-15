# For the design reviewer

Sigilo is a design, not an implementation yet. We're writing the first code while it's reviewed, and nothing is released before the review (roadmap, step 0).

Read [architecture.md](../architecture.md) sections 3, 7, 8 and 14, then the [spec](../../spec/README.md). The points below are where we're least sure, most important first.

## Where we want your judgment

1. **Insider lockout.** A malicious member can rotate the queue's authorization key and lock the others out (spec/05 §5.6, spec/04 §4.7). Is there a scheme where a server that can't read MLS only accepts a rotation that matches a committed epoch?
2. **The rotation secret.** A secret that survives epochs until someone is removed drives resync and queue authorization (spec/02 §2.3, spec/04 §4.4). What does a removed or briefly compromised member keep that we haven't listed?
3. **Deterministic commit validation.** If two clients disagree on one commit, the group forks. Validity now depends only on the commit and the group, with a one-day bound on clocks for KeyPackage lifetimes and removal proofs carried in the commit (spec/04 §4.5). Is anything left that depends on local state, and does it hold across SDK versions?
4. **The backup as a drop box.** Devices can only add to it, so that shared terminals can't read it, and it holds each device's signature key and each group's rotation secret, so that a restored client can replace its own leaf (architecture §10, spec/04 §4.6, spec/09). Is that a fair trade, given that the backup already holds the identity key? And are the checks on a join request enough, given that a member accepts it by hand (spec/04 §4.8)?
5. **Outer layer and metadata.** What the delivery service still learns from kinds, sizes, timing and `KeyPackageRef`s (spec/03 §3.6, architecture §14).
6. **Calls.** Shared media key, the transition window after a removal, and the lack of sender authentication inside a call (spec/08 §8.3).
7. **Trust in the directory** before key transparency: pinning, hidden devices and hidden revocations (spec/01, spec/06 §6.9).

## What we already checked

A throwaway prototype (not in this repository) on OpenMLS 0.9.2 with `openmls_libcrux_crypto` 0.4.0, December 2026.

| Claim | Result |
| --- | --- |
| X-Wing suite `0x004D` | Works, behind the feature `draft-ietf-mls-pq-ciphersuites` |
| Custom credential type and custom extensions in KeyPackage, GroupContext and the Welcome's GroupInfo | Work |
| `required_capabilities` keeps out a member with another credential type | Works |
| A commit can be inspected and rejected, and another for the same epoch applied | Works |
| External commit replaces the old leaf | Only when the signature key is the same; the replaced device, if still running, sees itself removed |
| State in SQLite encrypted with SQLCipher survives a restart | Works |
| A device given only a public key can add to the backup and can't read it; a new device with the recovery key replaces the lost one | Works (HPKE with X-Wing) |
| Adding and removing in one commit while sending the new rotation secret | Impossible: fixed in spec/04 §4.5 |
| A receiver checks a KeyPackage's lifetime against its own clock | Yes: an `Add` the adder accepted is rejected by a member who processes it after the KeyPackage expires, and a Welcome into a tree with such a leaf fails unless the joiner skips that check. Bounded in spec/04 §4.5 |
| An external commit with a new signature key, removing nothing | Adds the device next to the user's other leaves (spec/04 §4.6) |
| A removal proof in the commit's `authenticated_data` | Every member reads the same bytes |

### Cost by group size

Leaves are devices. "Cold": everyone added in one commit. "Warm": every member has committed once, so the tree is full. One desktop core; slower machines will take longer. Sizes are the MLS messages, before the envelope's padding.

| Suite | Leaves | Tree | Create update | Join | Update commit | Welcome |
| --- | --- | --- | --- | --- | --- | --- |
| X-Wing | 50 | warm | 3 ms | 8 ms | 16 KB | 133 KB |
| X25519 | 50 | warm | 1 ms | 4 ms | 1 KB | 14 KB |
| X-Wing | 100 | cold | 6 ms | 10 ms | 126 KB | 148 KB |
| X-Wing | 100 | warm | 5 ms | 17 ms | 18 KB | 265 KB |
| X25519 | 100 | warm | 1 ms | 8 ms | 1 KB | 27 KB |
| X-Wing | 500 | cold | 24 ms | 49 ms | 597 KB | 696 KB |
| X-Wing | 500 | warm | 21 ms | 99 ms | 23 KB | 1.3 MB |
| X25519 | 500 | warm | 4 ms | 40 ms | 1 KB | 132 KB |

Time isn't the limit; bandwidth is. With X-Wing, commits and Welcomes are 8 to 16 times larger than with X25519.
