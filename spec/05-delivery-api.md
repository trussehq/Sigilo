# 5. Delivery service API

The delivery service stores and forwards envelopes. It has no notion of users or devices: no request carries an identity, and the host's JWTs aren't accepted (architecture, section 4).

## 5.1 Resources

| Resource | Identified by | Created with | Authorized by |
| --- | --- | --- | --- |
| **Queue** | `queue_id`, 16 random bytes | An anonymous token | The queue authorization key (02, section 2.6) |
| **GroupInfo slot** | The queue's `queue_id` | With the queue | The queue authorization key |
| **Mailbox** | `mailbox_id`, 16 random bytes | An anonymous token | The mailbox key (section 5.7), to read; anyone may post |
| **Attachment** | `attachment_id`, 16 random bytes | An anonymous token | Knowing the `attachment_id` (section 5.8) |
| **Box** (backup) | `box_id`, derived from the recovery key | An anonymous token | Writer keys to add, the read key to read ([09](09-backup.md), section 9.5) |

## 5.2 Transport

- One WebSocket connection per client, over TLS 1.3, at `/v0/ws`. Every frame is a binary message carrying one TLS-encoded `ClientFrame` or `ServerFrame`.
- On connect, the server sends `Hello`:

  ```
  struct {
    uint8  version;          // 0
    opaque nonce[32];        // random, fresh per connection
    uint32 max_frame_size;
  } Hello;
  ```

- Every client request has a `request_id`, a `uint64` that starts at 1 and grows by one per request on the connection. The server answers each one with a `Response` that echoes it. Push frames (section 5.4) have `request_id = 0`.
- Envelopes inside frames are `opaque envelope<V>` holding the bytes of 03.

```
enum {
  reserved(0),
  create_queue(1), publish(2), fetch(3), subscribe(4), unsubscribe(5),
  put_group_info(6), get_group_info(7), rotate_queue_key(8),
  create_mailbox(9), post_welcome(10), fetch_mailbox(11), delete_mailbox(12),
  create_attachment(13), knock(14),
  create_box(15), add_box_writer(16), remove_box_writer(17), put_box_entry(18),
  delete_box_entry(19), list_box(20), get_box_entry(21), delete_box(22),
  get_attachment(23),
  (255)
} RequestType;

struct {
  uint64      request_id;
  RequestType request_type;
  opaque      body<V>;           // the request struct of section 5.4 to 5.8
  opaque      signature<V>;      // section 5.3; empty where no key applies
} ClientFrame;
```

## 5.3 Signed requests

Requests on a queue are signed with the queue authorization key, and reads of a mailbox with the mailbox key:

```
struct {
  opaque      nonce[32];         // from Hello
  uint64      request_id;
  RequestType request_type;
  opaque      body<V>;
} SignedRequestTBS;

signature = SigiloSignWithLabel(key, "request", SignedRequestTBS)
```

The server checks the signature against the stored public key and rejects a `request_id` that isn't the next one on the connection. The connection nonce and the `request_id` keep a captured signature from being replayed on another connection or twice on this one. The server never sees a secret, so a dump of its database gives no access to any queue.

## 5.4 Queues

```
struct {
  opaque token<V>;                       // 07
  opaque queue_id[16];
  SignaturePublicKey auth_public_key;
} CreateQueue;                           // not signed: the token pays

struct {
  opaque queue_id[16];
  opaque envelope<V>;                    // message, ephemeral or external_commit
  uint32 expires_in;                     // seconds; 0 means the queue's retention
} Publish;                               // signed
// response: uint64 seq

struct {
  opaque token<V>;                       // 07
  opaque queue_id[16];
  opaque envelope<V>;                    // join_request (04, section 4.8)
} Knock;                                 // not signed: the token pays
// response: empty

struct {
  opaque queue_id[16];
  uint64 after_seq;
  uint16 max;
} Fetch;                                 // signed
// response: QueueItem items<V>, or cursor_expired with the oldest seq kept

struct {
  uint64 seq;
  uint64 received_at;                    // seconds, rounded to the minute
  opaque envelope<V>;
} QueueItem;

struct {
  opaque queue_id[16];
  uint64 after_seq;
} Subscribe;                             // signed; Unsubscribe has the same body
```

- A `Knock` is stored like any other item, with the queue's retention. The envelope MUST be a `join_request` (`envelope_rejected` otherwise, and the token isn't spent). The server answers `ok` whether or not the queue exists, so it can't be used to find IDs, and the token is spent either way, in the same transaction. For the same reason a knock past the daily limit is dropped and still answers `ok`. A knock stays 7 days, doesn't count against the members' envelopes per minute or the queue's room, and is bounded by the daily limit instead.
- `seq` is assigned in the same transaction that stores the envelope: per queue it starts at 1, grows by one and has no gaps. That total order is the only consistency guarantee of the service.
- `Subscribe` answers `ok`, then sends what is stored after `after_seq` and then pushes new items until `Unsubscribe` or disconnect. A push is a `Response` with `request_id = 0`, `status = ok` and this body, one per item and in `seq` order:

  ```
  struct {
    opaque    queue_id[16];
    QueueItem item;
  } Push;
  ```

  The same `after_seq` rules apply as for `Fetch` (`cursor_expired` if it is behind what the queue keeps). A connection can subscribe to many queues. A push can arrive between a request and its answer, so a client reads `request_id = 0` frames at any time. A client that gets an item that doesn't follow the last one it has, reads the queue with `Fetch` instead, and one it already has, drops. `Unsubscribe` is signed like `Subscribe`, and a queue's subscribers are known only to the connection that holds them.

  A subscription is as good as the key that made it. When that key is replaced, the server pushes what the key still reads (section 5.6) and ends the subscription with a `Response` with `request_id = 0`, `status = bad_signature` and the body `opaque queue_id[16]`. The client reads its way to the new key and subscribes again. A removed member who keeps a connection open gets no envelope published after their key was replaced.
- **Retention.** An envelope is deleted when its age passes the queue's retention (30 days by default, set by the operator) or its `expires_in`, whichever is first. `ephemeral` envelopes are kept at most `ephemeral_ttl` (60 seconds by default, and fewer if `expires_in` says so) and only pushed to subscribers; `Fetch` doesn't return them after that. They take a sequence number like any envelope, but their going, like a knock's, doesn't make a reader's cursor expire: the oldest sequence number kept (`cursor_expired`) only moves for envelopes that were meant to last. A reader that was away only misses what it was never meant to keep.
- The server keeps no state per reader: no acknowledgments, no read positions, no list of subscribers beyond the open connections.
- **Several instances.** An instance that stores an item tells the others through the database (`NOTIFY` on commit), so a subscriber hears about an item stored by any instance. The notification only says which queue; each connection reads the items from its own last position. A connection also looks at its queues every five minutes, in case a notification got lost. The database connection that listens can't go through a pooler in transaction mode.

## 5.5 GroupInfo slot

```
struct {
  opaque queue_id[16];
  opaque envelope<V>;      // kind group_info
} PutGroupInfo;            // signed; replaces the previous one

struct {
  opaque queue_id[16];
} GetGroupInfo;            // signed
// response: the envelope, or not_found
```

## 5.6 Rotating the queue key

At each rotation epoch (04, section 4.4) the queue gets a new authorization key:

```
struct {
  opaque queue_id[16];
  SignaturePublicKey new_auth_public_key;
} RotateQueueKeyTBS;

struct {
  RotateQueueKeyTBS tbs;
  opaque rotation_signature<V>;   // SigiloSignWithLabel(current key, "queue key rotation", tbs)
} RotateQueueKey;                 // also signed as a request with the current key
```

- The committer sends it once its commit has won (04, section 4.5). If it doesn't (it went offline), any other member who processed the commit MAY send it: every member computes the same new key. A rotation to the key already registered succeeds without changes.
- The server keeps the previous key valid for `rotation_grace` (10 minutes by default), so requests in flight still pass. It reads only as an old key does (below), from the moment it's replaced, and it can't change the key: only the current one does, so a removed member doesn't get to replace the key in those minutes.
- **Old keys read, and nothing else.** When a key is replaced the server keeps it, with the queue's last `seq` at that moment, for the queue's retention. A `Fetch` signed with it returns the items after `after_seq` up to that `seq`, and `bad_signature` once there are none: an old key never gets an empty answer, so its reader can't take it for the end of the queue. It doesn't get `cursor_expired` either, since it couldn't resync; what is gone is gone. Every other request signed with it, `Subscribe` included, is refused after the grace period; a `Subscribe` accepted in it ends as section 5.4 says. These reads have an allowance of their own (section 5.9). The server keeps at most the newest 100 old keys of a queue.
- **Catching up.** A device that was off while someone was removed reads with the key it has up to the commit that removed them, takes the next key from it, and goes on with that one, until it reaches the current key. A client registers each rotation before it processes the next item, so a key nobody registered isn't skipped over. The removed member reads nothing published after their key was replaced.
- **The weakness.** The server can't tell whether a rotation matches a valid commit, so a malicious member can rotate to a key only they know and lock the others out. The lockout is visible to everyone. Recovery is in 04, section 4.7 **[open]**.

## 5.7 Mailboxes

```
struct {
  opaque token<V>;
  opaque mailbox_id[16];
  SignaturePublicKey mailbox_public_key;   // a random Ed25519 key of the device, used only here
} CreateMailbox;                           // not signed: the token pays

struct {
  opaque mailbox_id[16];
  opaque envelope<V>;                      // kind welcome
} PostWelcome;                             // not signed; rate-limited per mailbox

struct {
  opaque mailbox_id[16];
  uint64 after_seq;
  uint16 max;
} FetchMailbox;                            // signed with the mailbox key

struct {
  opaque mailbox_id[16];
} DeleteMailbox;                           // signed with the mailbox key
```

Mailbox items are kept for `mailbox_retention` (180 days by default), longer than queue items, so a device that is off for months still finds its Welcomes. Past that, `FetchMailbox` returns `cursor_expired` like `Fetch`, and the device's other devices add it to the groups it missed (01, section 1.7). The mailbox key isn't derived from the device's MLS keys, so the delivery service can't link the mailbox to a leaf.

## 5.8 Attachments

```
struct {
  opaque token<V>;
  opaque attachment_id[16];
  uint64 size;              // padded size, a power of two
  uint32 expires_in;
} CreateAttachment;
// response: opaque upload_url<V>; opaque download_url<V>;   both pre-signed for the object storage

struct {
  opaque attachment_id[16];
} GetAttachment;                            // not signed, no token
// response: opaque download_url<V>;
```

`size` is a power of two from 2^10 to 2^30 (`malformed` otherwise). `expires_in` is capped at 30 days and 0 means 30 days. The delivery service records the ID and when it expires, and hands out the two URLs; it never sees the content. The token is spent in the same transaction that records the ID, and a taken ID is `id_taken`. The object storage is the operator's: a service started without one answers `not_found`. Backup boxes (09, section 9.5) keep their entries in the same storage. The delivery service makes up the name of every object (`attachments/` and the attachment ID, or `boxes/` and a hash of the box ID and the entry ID), so that the storage's own logs don't carry either ID. The storage MUST answer `404` for an object that isn't there, and nothing else: a reader of a backup box (09, section 9.5) takes `404` for an entry whose upload never finished and skips it, and any other answer for an error.

The upload URL takes exactly `size` bytes: the length is part of what is signed, so no one stores more than was declared and counted. URLs stop working after a while (an hour in the reference server, never past the attachment's expiry), so the message carries the `attachment_id`, not a URL, and a reader asks for one with `GetAttachment`. Knowing the ID is what gives the right to read: the request takes no signature and no token. It answers `not_found` for an attachment that doesn't exist or has expired, and is limited per attachment (section 5.9). The delivery service learns that the connection asking knows the ID, so a client SHOULD ask on a connection that isn't subscribed to queues.

The content is encrypted by the client with a fresh key sent inside the group's message, and padded to a power of two. The format of that encryption is outside v0.

**Deleting.** When an attachment expires, and when a backup entry or box is deleted, the delivery service deletes the object, and deletes it again two days later: an upload URL handed out before can still write it in between, and a deletion can fail. Until that last deletion the object's name stays on a list, with that day and nothing else, and the ID can't be used again (`id_taken`). An upload that takes longer than that to finish would stay; the operator SHOULD also have the storage expire what is under `attachments/` after more than 30 days.

## 5.9 Errors and limits

```
enum {
  ok(0), malformed(1), bad_signature(2), unknown_queue(3), unknown_mailbox(4),
  bad_token(5), token_spent(6), id_taken(7), envelope_rejected(8),
  cursor_expired(9), not_found(10), rate_limited(11), quota_exceeded(12),
  (255)
} Status;

struct {
  uint64 request_id;
  Status status;
  opaque body<V>;           // the response struct, or details for the error
} Response;
```

- An unsigned request and a signed one fail the same way when the queue or mailbox doesn't exist and when the signature is wrong (`bad_signature`), so the server doesn't reveal which IDs exist.
- Limits are per queue or mailbox, never per connection or client: the service doesn't know who is behind a request, and a limit per connection would only push people to open more. The operator sets them. The defaults of the reference server are in parentheses.

  | Limit | Applies to | Answer past it |
  |---|---|---|
  | envelopes per minute, all members together (300) | `Publish` to a queue | `rate_limited` |
  | bytes stored at once (256 MiB) | `Publish` to a queue | `quota_exceeded` |
  | `ephemeral` envelopes per minute (120), apart from the members' messages | `Publish` to a queue | `rate_limited` |
  | `PostWelcome` per hour (120) | a mailbox | `rate_limited` |
  | bytes stored at once (64 MiB) | a mailbox | `quota_exceeded` |
  | `Knock` per day (24) | a queue | none: dropped, answers `ok` |
  | `Fetch` and `Subscribe` per minute, all readers together (1200) | a queue | `rate_limited` |
  | `Fetch` with an old key, as many again and counted apart (section 5.6) | a queue | `rate_limited` |
  | `FetchMailbox` per minute (600) | a mailbox | `rate_limited` |
  | `GetAttachment` per minute (600) | an attachment | `rate_limited` |
  | subscribers at once (2000) | a queue | `quota_exceeded` |
  | padded bytes stored (1 GiB) and an entry's size (32 MiB) | a box | `quota_exceeded`, `malformed` |
  | writer keys at once (64) | a box | `quota_exceeded` |
  | signed requests per minute (600) | a box | `rate_limited` |

  A request that is refused takes no sequence number and nothing from the allowance. The rates are counted in a sliding window of a minute, an hour or a day: the count of the current window plus the share of the last one that still overlaps, so a boundary doesn't let twice the rate through. Reads and subscribers are counted in memory by each instance, because counting a read in the database would turn it into a write on the row that every publisher waits for; with several instances those limits are that many times larger. Only a request with a valid signature is counted, so nobody can use up a queue's reads, or a box's requests, without its key. A subscription is released when the connection unsubscribes or hangs up. The room comes back when the retention deletes an item. The envelope size is bounded by its bucket (03, section 3.1), and the GroupInfo slot holds one envelope, so neither counts here.

## 5.10 What the delivery service MUST NOT do

These are tested (architecture, section 19):

1. Accept any field that names a user or a device.
2. Store anything that links two queues or two mailboxes: no per-reader state, no shared keys, no connection logs.
3. Write a queue ID, mailbox ID, attachment ID, box ID, writer key, token or IP address to a log line, a metric label or a trace attribute.
4. Share a database, credentials or logs with the directory.

## 5.11 Open questions

1. Insider lockout (section 5.6).
2. `received_at` rounded to the minute: useful for clients to show "sent at", but it's more timing information in the database. Clients could use the sender's timestamp inside MLS instead.
3. Whether `PostWelcome` should cost a token to stop mailbox flooding.
4. Push for mobile devices without leaking queue IDs to the push provider (later, with the bindings).

