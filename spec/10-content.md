# 10. Message content

What an application message says. It's the content of an MLS application message, so only the group reads it; the delivery service carries it inside an envelope ([03](03-envelope.md)) like anything else.

## 10.1 Format

A message is a `mimiContent` of [draft-ietf-mimi-content-10](https://datatracker.ietf.org/doc/draft-ietf-mimi-content/10/) (media type `application/mimi-content`): a CBOR array with a salt, the message it replaces, a topic, an expiration, the message it replies to, an extensions map and one part, which may hold more parts. Text, replies, edits, deletions, reactions and attachments are all this one structure. The draft defines it; this document says what Sigilo adds.

- Encoders MUST use the deterministic CBOR of RFC 8949 section 4.2.1. A receiver MUST refuse indefinite lengths and repeated keys, and the SDK also refuses anything that isn't deterministic.
- A receiver MUST refuse: more than 4 levels of parts or of extension values, more than 1024 parts, a topic over 4096 bytes, part semantics or a cardinality it doesn't know.
- A receiver MUST NOT refuse a message for naming a message it doesn't have, or for a disposition, content type or language it doesn't know.
- The salt is 16 random bytes.

The SDK reads and writes the format. It also still carries any bytes, for a host that has its own.

## 10.2 Who and where

The format names the sender and the room with URIs. Sigilo's are:

```
mimi://sigilo.invalid/u/<user_id, lower-case hex>
mimi://sigilo.invalid/r/<group_id, lower-case hex>
```

They name no host, so every client of a group computes the same ones. A message need not carry them in its extensions (keys 1 and 2). If it does, they MUST be those of the MLS sender and of the group, or the receiver refuses it.

## 10.3 Message IDs

A reply, an edit and a reaction name a message by its ID, which each client computes:

```
hash = SHA-256( uint16(len(sender_uri)) || sender_uri || uint16(len(room_uri)) || room_uri || message || salt )
message_id = 0x01 || hash[0..31]     // 32 bytes; 0x01 is SHA-256
```

`message` is the whole encoding, salt included.

## 10.4 What the application does

The SDK keeps the history as bytes and doesn't follow what one message says about another, so these are the application's:

- An edit or a deletion (`replaces`) MUST be applied only if its sender is the sender of the message it replaces. A deletion of another member's message needs a rule that v0 doesn't have.
- Two messages with the same ID are one.
- `expires`: the SDK carries it and deletes nothing. An application that acts on it ignores a time more than a year away.
- Attachments (an external part): encrypting with AES-128-GCM, uploading to the URL the delivery service gives ([05](05-delivery-api.md), section 5.8), checking the hash and decrypting. The part's URL names the attachment (10.5): never put a pre-signed URL there, since it stops working.

## 10.5 Open

1. The draft isn't final: a change to it changes this document.
2. How a part names an attachment of the delivery service (10.4): a URI scheme, before two applications need to read each other's.
3. Delivery and read reports are another draft, and call invitations are [08](08-calls.md).
