## Default Permission

Messaging as the signed-in user. Eight commands are left out, because each gives away or takes away more than a message can:
`allow-approve-device` lets another device read everything from then on, `allow-send-identity-key` gives another one the key that approves devices, `allow-accept-join-request` lets a computer into a group, `allow-trust-new-identity` accepts
that a contact is who the directory now says, `allow-create-recovery-key` and `allow-change-recovery-key` hand out the key that opens the
whole backup, `allow-use-recovery-key` sends what the backup holds to whoever
knows the key typed there, and `allow-revoke-device` locks one of the user's computers out for good. Grant them only to a
screen that asks the user first.

#### This default permission set includes the following:

- `allow-connect`
- `allow-disconnect`
- `allow-set-token`
- `allow-lookup`
- `allow-create-group`
- `allow-add-user`
- `allow-remove-user`
- `allow-leave-group`
- `allow-groups`
- `allow-history`
- `allow-devices`
- `allow-request-identity-key`
- `allow-decline-identity-key`
- `allow-decline-join-request`
- `allow-send`

## Permission Table

<table>
<tr>
<th>Identifier</th>
<th>Description</th>
</tr>


<tr>
<td>

`sigilo:allow-accept-join-request`

</td>
<td>

Enables the accept_join_request command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-accept-join-request`

</td>
<td>

Denies the accept_join_request command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-add-user`

</td>
<td>

Enables the add_user command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-add-user`

</td>
<td>

Denies the add_user command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-approve-device`

</td>
<td>

Enables the approve_device command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-approve-device`

</td>
<td>

Denies the approve_device command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-change-recovery-key`

</td>
<td>

Enables the change_recovery_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-change-recovery-key`

</td>
<td>

Denies the change_recovery_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-connect`

</td>
<td>

Enables the connect command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-connect`

</td>
<td>

Denies the connect command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-create-group`

</td>
<td>

Enables the create_group command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-create-group`

</td>
<td>

Denies the create_group command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-create-recovery-key`

</td>
<td>

Enables the create_recovery_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-create-recovery-key`

</td>
<td>

Denies the create_recovery_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-decline-identity-key`

</td>
<td>

Enables the decline_identity_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-decline-identity-key`

</td>
<td>

Denies the decline_identity_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-decline-join-request`

</td>
<td>

Enables the decline_join_request command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-decline-join-request`

</td>
<td>

Denies the decline_join_request command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-devices`

</td>
<td>

Enables the devices command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-devices`

</td>
<td>

Denies the devices command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-disconnect`

</td>
<td>

Enables the disconnect command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-disconnect`

</td>
<td>

Denies the disconnect command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-groups`

</td>
<td>

Enables the groups command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-groups`

</td>
<td>

Denies the groups command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-history`

</td>
<td>

Enables the history command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-history`

</td>
<td>

Denies the history command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-leave-group`

</td>
<td>

Enables the leave_group command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-leave-group`

</td>
<td>

Denies the leave_group command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-lookup`

</td>
<td>

Enables the lookup command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-lookup`

</td>
<td>

Denies the lookup command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-remove-user`

</td>
<td>

Enables the remove_user command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-remove-user`

</td>
<td>

Denies the remove_user command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-request-identity-key`

</td>
<td>

Enables the request_identity_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-request-identity-key`

</td>
<td>

Denies the request_identity_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-revoke-device`

</td>
<td>

Enables the revoke_device command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-revoke-device`

</td>
<td>

Denies the revoke_device command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-send`

</td>
<td>

Enables the send command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-send`

</td>
<td>

Denies the send command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-send-identity-key`

</td>
<td>

Enables the send_identity_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-send-identity-key`

</td>
<td>

Denies the send_identity_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-set-token`

</td>
<td>

Enables the set_token command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-set-token`

</td>
<td>

Denies the set_token command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-trust-new-identity`

</td>
<td>

Enables the trust_new_identity command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-trust-new-identity`

</td>
<td>

Denies the trust_new_identity command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:allow-use-recovery-key`

</td>
<td>

Enables the use_recovery_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`sigilo:deny-use-recovery-key`

</td>
<td>

Denies the use_recovery_key command without any pre-configured scope.

</td>
</tr>
</table>
