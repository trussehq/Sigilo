//! A minimal Tauri 2 app that uses `tauri-plugin-sigilo`. FOR TRYING THE PLUGIN, NOT A MODEL OF A REAL APP:
//! where a real app would sign in its user and keep the database key in the operating system's key store, this
//! one asks a throwaway login (`dev_services`) for a token and keeps the key in a file next to the database.
//!
//! Everything is set by environment variables, so that one build can play several users:
//!
//! - `SIGILO_EXAMPLE_DELIVERY`, `SIGILO_EXAMPLE_DIRECTORY`, `SIGILO_EXAMPLE_LOGIN`: where the services are.
//! - `SIGILO_EXAMPLE_NAME`: who this user is (a subject of the throwaway login).
//! - `SIGILO_EXAMPLE_DATA`: where the databases and their keys go.
//! - `SIGILO_EXAMPLE_POLL_MS`: how often to look for invitations (the plugin's default if not set).
//! - `SIGILO_EXAMPLE_WINDOW`: `main` (can chat) or `trusted` (can also approve devices): see `capabilities/`.
//! - `SIGILO_EXAMPLE_SELFTEST`: a role (`ana`, `bruno`, `bruno2`) that runs by itself; none: use it by hand.
//! - `SIGILO_EXAMPLE_PARTNER`, `SIGILO_EXAMPLE_SHARED`: who the other user is, and a folder the roles use to
//!   wait for each other (and where each writes its results).

use std::{fs, io::Write, path::PathBuf};

use serde_json::{json, Value};
use tauri::{AppHandle, Manager, State, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_sigilo::Config;

struct Example {
    name: String,
    partner: String,
    login: String,
    selftest: Option<String>,
    shared: PathBuf,
}

fn var(name: &str) -> Option<String> {
    std::env::var(format!("SIGILO_EXAMPLE_{name}")).ok().filter(|v| !v.is_empty())
}

/// What the page needs to know. Not where the services are, and nothing that unlocks the database.
#[tauri::command]
fn example_config(example: State<Example>) -> Value {
    json!({
        "name": example.name,
        "partner": example.partner,
        "login": example.login,
        "selftest": example.selftest,
    })
}

/// The roles of a self-test wait for each other through files in a shared folder.
fn shared_file(example: &Example, key: &str) -> Result<PathBuf, String> {
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("bad key".into());
    }
    Ok(example.shared.join(key))
}

#[tauri::command]
fn example_put(example: State<Example>, key: String, value: String) -> Result<(), String> {
    fs::create_dir_all(&example.shared).map_err(|e| e.to_string())?;
    fs::write(shared_file(&example, &key)?, value).map_err(|e| e.to_string())
}

#[tauri::command]
fn example_get(example: State<Example>, key: String) -> Result<Option<String>, String> {
    Ok(fs::read_to_string(shared_file(&example, &key)?).ok())
}

/// One line of the self-test's result: on stdout and in `<shared>/<role>.log`.
#[tauri::command]
fn example_report(example: State<Example>, line: String) -> Result<(), String> {
    println!("[{}] {line}", example.selftest.as_deref().unwrap_or("manual"));
    let Some(role) = &example.selftest else { return Ok(()) };
    fs::create_dir_all(&example.shared).map_err(|e| e.to_string())?;
    let mut log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(example.shared.join(format!("{role}.log")))
        .map_err(|e| e.to_string())?;
    writeln!(log, "{line}").map_err(|e| e.to_string())
}

/// The application starts again with the same arguments and environment: what a crash or an update does.
#[tauri::command]
fn example_restart(app: AppHandle) {
    app.restart()
}

#[tauri::command]
fn example_exit(app: AppHandle, code: i32) {
    app.exit(code)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let name = var("NAME").unwrap_or_else(|| "usuario".into());
    let data = PathBuf::from(var("DATA").unwrap_or_else(|| "sigilo-example-data".into()));
    let example = Example {
        partner: var("PARTNER").unwrap_or_default(),
        login: var("LOGIN").unwrap_or_else(|| "http://127.0.0.1:8083".into()),
        selftest: var("SELFTEST"),
        shared: PathBuf::from(var("SHARED").unwrap_or_else(|| "sigilo-example-shared".into())),
        name,
    };
    let window = var("WINDOW").unwrap_or_else(|| "main".into());

    // The key of each user's database. Here it is a file that is made the first time and read after that:
    // ONLY BECAUSE THIS IS AN EXAMPLE. A real app puts it in the operating system's key store (Keychain,
    // Credential Manager, Secret Service) and never next to the database it locks.
    let keys = data.join("keys");
    let mut config = Config::new(
        var("DELIVERY").unwrap_or_else(|| "ws://127.0.0.1:8081/v0/ws".into()),
        var("DIRECTORY").unwrap_or_else(|| "http://127.0.0.1:8082".into()),
        move |user| {
            let path = keys.join(format!("{}.key", hex(user)));
            if let Ok(bytes) = fs::read(&path) {
                return bytes.try_into().map_err(|_| "the key file is damaged".to_string());
            }
            let key: [u8; 32] = rand::random();
            fs::create_dir_all(&keys).and_then(|()| fs::write(&path, key)).map_err(|e| e.to_string())?;
            Ok(key)
        },
    );
    config.data_dir = Some(data.join("db"));
    if let Some(ms) = var("POLL_MS").and_then(|v| v.parse().ok()) {
        config.poll_every = std::time::Duration::from_millis(ms);
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_sigilo::init(config))
        .manage(example)
        .invoke_handler(tauri::generate_handler![
            example_config,
            example_put,
            example_get,
            example_report,
            example_restart,
            example_exit
        ])
        .setup(move |app| {
            let title = format!("Sigilo example: {}", app.state::<Example>().name);
            WebviewWindowBuilder::new(app, &window, WebviewUrl::App("index.html".into())).title(title).build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("the application");
}
