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
];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).build();
}
