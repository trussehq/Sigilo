//! Sigilo in a Tauri 2 application. The webview calls `plugin:sigilo|<command>` and hears what happens on the
//! channel it gives to `connect`; keys and database stay on the Rust side. See the README of this crate.

pub mod session;

use std::sync::Arc;

use serde_json::Value;
use tauri::{
    ipc::Channel,
    plugin::{Builder, TauriPlugin},
    Manager, Runtime, State,
};
use tokio::sync::Mutex;

pub use session::{Config, Failure, IssuerConfig, KeyProvider, Outgoing};
use session::{Request, Session};

struct Plugin {
    config: Arc<Config>,
    session: Mutex<Option<Session>>,
}

impl Plugin {
    async fn request(&self, request: Request) -> Result<Value, Failure> {
        match self.session.lock().await.as_ref() {
            Some(session) => session.request(request).await,
            None => Err(Failure::not_connected()),
        }
    }
}

#[tauri::command]
async fn connect<R: Runtime>(
    app: tauri::AppHandle<R>,
    plugin: State<'_, Plugin>,
    token: String,
    recovery_key: Option<String>,
    on_event: Channel<Value>,
) -> Result<Value, Failure> {
    let data_dir = match &plugin.config.data_dir {
        Some(dir) => dir.clone(),
        None => app
            .path()
            .app_data_dir()
            .map_err(|e| Failure { code: "store", message: e.to_string(), user_id: None })?
            .join("sigilo"),
    };
    // Held all along, so that two calls can't open the same database.
    let mut session = plugin.session.lock().await;
    if let Some(old) = session.take() {
        old.stop().await;
    }
    let events = Box::new(move |event| drop(on_event.send(event)));
    let (status, started) = Session::start(plugin.config.clone(), data_dir, token, recovery_key, events).await?;
    *session = started;
    Ok(status)
}

#[tauri::command]
async fn disconnect(plugin: State<'_, Plugin>) -> Result<(), Failure> {
    if let Some(session) = plugin.session.lock().await.take() {
        session.stop().await;
    }
    Ok(())
}

#[tauri::command]
async fn set_token(plugin: State<'_, Plugin>, token: String) -> Result<Value, Failure> {
    plugin.request(Request::SetToken(token)).await
}

#[tauri::command]
async fn lookup(plugin: State<'_, Plugin>, subject: String) -> Result<Value, Failure> {
    plugin.request(Request::Lookup(subject)).await
}

#[tauri::command]
async fn create_group(plugin: State<'_, Plugin>) -> Result<Value, Failure> {
    plugin.request(Request::CreateGroup).await
}

#[tauri::command]
async fn add_user(plugin: State<'_, Plugin>, group: String, user_id: String) -> Result<Value, Failure> {
    plugin.request(Request::AddUser { group, user_id }).await
}

#[tauri::command]
async fn remove_user(plugin: State<'_, Plugin>, group: String, user_id: String) -> Result<Value, Failure> {
    plugin.request(Request::RemoveUser { group, user_id }).await
}

#[tauri::command]
async fn leave_group(plugin: State<'_, Plugin>, group: String) -> Result<Value, Failure> {
    plugin.request(Request::Leave { group }).await
}

#[tauri::command]
async fn groups(plugin: State<'_, Plugin>) -> Result<Value, Failure> {
    plugin.request(Request::Groups).await
}

#[tauri::command]
async fn history(plugin: State<'_, Plugin>, group: String) -> Result<Value, Failure> {
    plugin.request(Request::History { group }).await
}

#[tauri::command]
async fn send(plugin: State<'_, Plugin>, group: String, message: Outgoing) -> Result<Value, Failure> {
    plugin.request(Request::Send { group, message }).await
}

#[tauri::command]
async fn create_recovery_key(plugin: State<'_, Plugin>) -> Result<Value, Failure> {
    plugin.request(Request::CreateRecoveryKey).await
}

#[tauri::command]
async fn change_recovery_key(plugin: State<'_, Plugin>) -> Result<Value, Failure> {
    plugin.request(Request::ChangeRecoveryKey).await
}

#[tauri::command]
async fn use_recovery_key(plugin: State<'_, Plugin>, key: String) -> Result<Value, Failure> {
    plugin.request(Request::UseRecoveryKey { key }).await
}

#[tauri::command]
async fn request_identity_key(plugin: State<'_, Plugin>) -> Result<Value, Failure> {
    plugin.request(Request::RequestIdentityKey).await
}

#[tauri::command]
async fn send_identity_key(plugin: State<'_, Plugin>, device_id: String) -> Result<Value, Failure> {
    plugin.request(Request::SendIdentityKey { device_id }).await
}

#[tauri::command]
async fn decline_identity_key(plugin: State<'_, Plugin>, device_id: String) -> Result<Value, Failure> {
    plugin.request(Request::DeclineIdentityKey { device_id }).await
}

#[tauri::command]
async fn accept_join_request(plugin: State<'_, Plugin>, group: String, device_id: String) -> Result<Value, Failure> {
    plugin.request(Request::AcceptJoinRequest { group, device_id }).await
}

#[tauri::command]
async fn decline_join_request(plugin: State<'_, Plugin>, group: String, device_id: String) -> Result<Value, Failure> {
    plugin.request(Request::DeclineJoinRequest { group, device_id }).await
}

#[tauri::command]
async fn devices(plugin: State<'_, Plugin>) -> Result<Value, Failure> {
    plugin.request(Request::Devices).await
}

#[tauri::command]
async fn revoke_device(plugin: State<'_, Plugin>, device_id: String) -> Result<Value, Failure> {
    plugin.request(Request::RevokeDevice { device_id }).await
}

#[tauri::command]
async fn approve_device(plugin: State<'_, Plugin>, request: String) -> Result<Value, Failure> {
    plugin.request(Request::ApproveDevice { request }).await
}

#[tauri::command]
async fn trust_new_identity(plugin: State<'_, Plugin>, user_id: String) -> Result<Value, Failure> {
    plugin.request(Request::TrustNewIdentity { user_id }).await
}

/// The plugin, for `tauri::Builder::plugin`.
pub fn init<R: Runtime>(config: Config) -> TauriPlugin<R> {
    Builder::new("sigilo")
        .invoke_handler(tauri::generate_handler![
            connect,
            disconnect,
            set_token,
            lookup,
            create_group,
            add_user,
            remove_user,
            leave_group,
            groups,
            history,
            send,
            approve_device,
            trust_new_identity,
            create_recovery_key,
            change_recovery_key,
            use_recovery_key,
            request_identity_key,
            send_identity_key,
            decline_identity_key,
            accept_join_request,
            decline_join_request,
            devices,
            revoke_device
        ])
        .setup(|app, _| {
            app.manage(Plugin { config: Arc::new(config), session: Mutex::new(None) });
            Ok(())
        })
        .build()
}
