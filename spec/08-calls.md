# 8. Calls

Sigilo doesn't carry media. The host's SFU (for example LiveKit with end-to-end encryption) does. Sigilo provides what the SFU must not know: the invitation, the room name and the media keys, all from the MLS group. The design follows Discord's [DAVE](https://daveprotocol.com/).

## 8.1 Invitation

A call starts with an MLS application message to the group:

```
struct {
  opaque call_id[16];        // random
  uint64 starts_at;          // seconds since the Unix epoch; 0: now
  opaque title<V>;           // optional, UTF-8
} CallInvite;

struct { opaque call_id[16]; } CallEnd;
```

**[open]** how these travel inside the MIMI content format (architecture, section 17), or as Sigilo's own application message type.

A call scheduled for later is the same invitation with `starts_at` in the future. It's sent when it's scheduled, so the inviter's device doesn't need to be on at the start time; each invited device keeps it and reminds its user locally. Changing or cancelling it is another message.

## 8.2 Room name

```
room_name = base32(SHA-256("Sigilo v0 room" || call_id))[0..26]
```

`call_id` is known only to the group, so the SFU can't link the room to the group, and two calls of the same group get unrelated rooms.

## 8.3 Media keys

```
call_media_secret(epoch) = MLS-Exporter("Sigilo v0 call media", call_id, KDF.Nh)
media_key(epoch)         = SigiloExpandWithLabel(call_media_secret(epoch), "shared media key", "", 32)
key_index(epoch)         = epoch mod 16
```

- The key changes with every epoch. Someone removed from the group stops being able to decrypt from the next epoch on, and someone who joins can't decrypt media from before.
- v0 uses LiveKit's shared-key mode: every participant encrypts with `media_key(epoch)` under `key_index(epoch)`. Receivers keep the previous key for a short time, so frames already in flight still decrypt.
- **[open]** Per-sender keys, as DAVE does, so a participant can't impersonate another inside the call.
- **[open]** Whether switching keys at each epoch works with LiveKit's key provider without cutting media.

## 8.4 Joining the SFU

The SFU's access token comes from the host, which then learns who joins which room unless it issues tokens anonymously. A host that wants the same guarantees as the delivery service SHOULD issue SFU access tokens in exchange for a Sigilo anonymous token (07) instead of the user's identity, and give each participant a random identity for the room. That part is the host's; Sigilo only provides the room name and the keys.

## 8.5 Open questions

1. Invitation format (section 8.1).
2. Per-sender media keys (section 8.3).
3. Key switching with LiveKit (section 8.3).
4. Whether the call screen should show that a participant's leaf changed in the middle of a call.
