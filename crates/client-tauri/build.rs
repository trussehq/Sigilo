const COMMANDS: &[&str] = &[
    "connect",
    "disconnect",
    "set_token",
    "lookup",
    "create_group",
    "add_user",
    "remove_user",
    "leave_group",
    "groups",
    "history",
    "send",
    "approve_device",
    "trust_new_identity",
    "create_recovery_key",
    "change_recovery_key",
    "use_recovery_key",
    "request_identity_key",
    "send_identity_key",
    "decline_identity_key",
    "accept_join_request",
    "decline_join_request",
    "devices",
    "revoke_device",
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).build();
}
