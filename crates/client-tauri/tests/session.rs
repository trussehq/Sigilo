//! The plugin's sessions against the real services, without a webview: what the commands ask and what the
//! channel tells.

#[path = "../../client/tests/common/mod.rs"]
mod common;

use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use common::*;
use serde_json::{json, Value};
use tauri_plugin_sigilo::{
    session::{Request, Session},
    Config, Failure, IssuerConfig, Outgoing,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinHandle,
};

/// One installation of the application: its data folder survives a restart.
struct App {
    config: Arc<Config>,
    dir: tempfile::TempDir,
    token: String,
}

struct Running {
    status: Value,
    session: Option<Session>,
    events: mpsc::UnboundedReceiver<Value>,
}

impl App {
    fn new(config: Config, host: &Host, subject: &str) -> Self {
        Self::with_poll(config, host, subject, Duration::from_millis(200))
    }

    /// Looks for news every `poll_every`: what the plugin does every few of them (asking again, upkeep) follows.
    fn with_poll(mut config: Config, host: &Host, subject: &str, poll_every: Duration) -> Self {
        config.poll_every = poll_every;
        Self { config: Arc::new(config), dir: tempfile::tempdir().unwrap(), token: host.token(subject, false) }
    }

    async fn start(&self) -> Running {
        self.try_start(None).await.unwrap()
    }

    async fn start_with(&self, recovery_key: String) -> Running {
        self.try_start(Some(recovery_key)).await.unwrap()
    }

    async fn try_start(&self, recovery_key: Option<String>) -> Result<Running, Failure> {
        let (sender, events) = mpsc::unbounded_channel();
        let sink = Box::new(move |event| drop(sender.send(event)));
        let dir = self.dir.path().to_path_buf();
        let (status, session) =
            Session::start(self.config.clone(), dir, self.token.clone(), recovery_key, sink).await?;
        Ok(Running { status, session, events })
    }
}

fn config(delivery: &str, directory: &str) -> Config {
    let mut config = Config::new(delivery, directory, |user| Ok([user[0]; 32]));
    // The members that look after a rejoin don't wait ten seconds here.
    config.group_info_wait = Some(Duration::ZERO);
    config
}

impl Running {
    async fn ask(&self, request: Request) -> Value {
        self.session.as_ref().expect("connected").request(request).await.unwrap()
    }

    async fn refused(&self, request: Request) -> &'static str {
        self.session.as_ref().expect("connected").request(request).await.unwrap_err().code
    }

    /// The next event of this type; the ones before it are passed over.
    #[track_caller]
    fn event<'a>(&'a mut self, kind: &'a str) -> impl std::future::Future<Output = Value> + 'a {
        let caller = std::panic::Location::caller();
        async move { self.wait_for(&[kind], caller).await.remove(0) }
    }

    /// Everything that comes up to the next event of this type, that one last.
    async fn until(&mut self, kind: &str) -> Vec<Value> {
        let mut seen = Vec::new();
        let wait = async {
            loop {
                let event = self.events.recv().await.expect("the session is running");
                assert_ne!(event["type"], "error", "{event}");
                let done = event["type"] == kind;
                seen.push(event);
                if done {
                    break;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(30), wait).await.unwrap_or_else(|_| panic!("no {kind} event"));
        seen
    }

    /// The next event of each of these types, in the order given, whichever order they come in; the others are
    /// passed over. For events that two independent paths bring, so that neither is promised to come first.
    #[track_caller]
    fn events<'a>(&'a mut self, kinds: &'a [&'a str]) -> impl std::future::Future<Output = Vec<Value>> + 'a {
        let caller = std::panic::Location::caller();
        self.wait_for(kinds, caller)
    }

    async fn wait_for(&mut self, kinds: &[&str], caller: &std::panic::Location<'_>) -> Vec<Value> {
        let wait = async {
            let mut found = vec![None; kinds.len()];
            while found.iter().any(Option::is_none) {
                let event = self.events.recv().await.expect("the session is running");
                assert_ne!(event["type"], "error", "{event}");
                if let Some(at) = kinds.iter().position(|kind| event["type"] == *kind) {
                    found[at].get_or_insert(event);
                }
            }
            found.into_iter().flatten().collect()
        };
        tokio::time::timeout(Duration::from_secs(30), wait)
            .await
            .unwrap_or_else(|_| panic!("no {} event at {caller}", kinds.join(" and ")))
    }

    /// No event of this type for `how_long`; the others are passed over.
    async fn silence(&mut self, kind: &str, how_long: Duration) {
        let listen = async {
            loop {
                let event = self.events.recv().await.expect("the session is running");
                assert_ne!(event["type"], "error", "{event}");
                assert_ne!(event["type"], kind, "{event}");
            }
        };
        assert!(tokio::time::timeout(how_long, listen).await.is_err());
    }

    fn user_id(&self) -> String {
        self.status["userId"].as_str().expect("ready").into()
    }
}

fn text(text: &str) -> Outgoing {
    Outgoing { text: Some(text.into()), ..Default::default() }
}

fn subject(name: &str) -> String {
    format!("{name}-{:x}", rand::random::<u64>())
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn two_people_talk_through_the_plugin_and_one_is_taken_out() {
    let services = services().await;
    let (ana_is, bruno_is) = (subject("ana"), subject("bruno"));
    let ana_app = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let bruno_app = App::new(config(&services.delivery, &services.directory), &services.host, &bruno_is);
    let (ana, mut bruno) = (ana_app.start().await, bruno_app.start().await);
    assert_eq!(ana.status["state"], "ready");

    let group = ana.ask(Request::CreateGroup).await.as_str().unwrap().to_string();
    let bruno_id = ana.ask(Request::Lookup(bruno_is.clone())).await.as_str().unwrap().to_string();
    assert_eq!(bruno_id, bruno.user_id());
    ana.ask(Request::AddUser { group: group.clone(), user_id: bruno_id.clone() }).await;
    assert_eq!(bruno.event("joined").await["group"], *group);

    // What is sent arrives on its own, under the ID the sender got.
    let id = ana.ask(Request::Send { group: group.clone(), message: text("hola") }).await;
    let got = bruno.event("messages").await;
    let message = &got["messages"][0];
    assert_eq!((&got["group"], &message["text"], &message["id"]), (&json!(group), &json!("hola"), &id));
    assert_eq!(message["sender"], *ana.user_id());

    // A reply names it, and a delete says nothing.
    let mut ana = ana;
    let reply = Outgoing { in_reply_to: id.as_str().map(Into::into), ..text("buenas") };
    bruno.ask(Request::Send { group: group.clone(), message: reply }).await;
    assert_eq!(ana.event("messages").await["messages"][0]["inReplyTo"], id);
    let delete = Outgoing { replaces: id.as_str().map(Into::into), ..Default::default() };
    ana.ask(Request::Send { group: group.clone(), message: delete }).await;
    let deletion = bruno.event("messages").await["messages"][0].clone();
    assert_eq!((&deletion["replaces"], &deletion["text"]), (&id, &Value::Null));

    let bad = Outgoing { in_reply_to: Some("abc".into()), ..text("x") };
    assert_eq!(ana.refused(Request::Send { group: group.clone(), message: bad }).await, "refused");

    // The groups and what was said are there, and the group of the user's own devices isn't shown.
    let groups = ana.ask(Request::Groups).await;
    assert_eq!(groups.as_array().unwrap().len(), 1);
    assert_eq!(groups[0]["members"].as_array().unwrap().len(), 2);
    let history = ana.ask(Request::History { group: group.clone() }).await;
    let texts: Vec<_> = history.as_array().unwrap().iter().map(|m| m["text"].clone()).collect();
    assert_eq!(texts, [json!("hola"), json!("buenas"), Value::Null]);

    ana.ask(Request::RemoveUser { group: group.clone(), user_id: bruno_id }).await;
    assert_eq!(bruno.event("removed").await["group"], *group);
    assert_eq!(bruno.refused(Request::Send { group: group.clone(), message: text("?") }).await, "removed");
    assert_eq!(bruno.ask(Request::Groups).await[0]["active"], false);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_second_computer_waits_to_be_approved_and_then_gets_every_group() {
    let services = services().await;
    let ana_is = subject("ana");
    let office = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let home = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let ana = office.start().await;
    let group = ana.ask(Request::CreateGroup).await.as_str().unwrap().to_string();

    let waiting = home.start().await;
    assert_eq!((&waiting.status["state"], waiting.session.is_none()), (&json!("needsApproval"), true));
    let request = waiting.status["request"].as_str().unwrap().to_string();
    // Asking again, as after closing the application, shows the same.
    assert_eq!(home.start().await.status["request"], *request);
    ana.ask(Request::ApproveDevice { request }).await;

    let mut second = home.start().await;
    assert_eq!(second.status["state"], "ready");
    assert_eq!(second.event("joined").await["group"], *group);
    ana.ask(Request::Send { group: group.clone(), message: text("desde la oficina") }).await;
    assert_eq!(second.event("messages").await["messages"][0]["text"], "desde la oficina");

    // Restarted, it's the same device with its history.
    let device = second.status["deviceId"].clone();
    second.session.take().unwrap().stop().await;
    let again = home.start().await;
    assert_eq!(again.status["deviceId"], device);
    let history = again.ask(Request::History { group }).await;
    assert_eq!(history[0]["text"], "desde la oficina");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_user_who_lost_the_only_computer_comes_back_with_the_recovery_key() {
    let services = services().await;
    let (ana_is, bruno_is) = (subject("ana"), subject("bruno"));
    let lost = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let bruno_app = App::new(config(&services.delivery, &services.directory), &services.host, &bruno_is);
    let (mut ana, mut bruno) = (lost.start().await, bruno_app.start().await);

    // The key is made once, and the backup follows the groups made after it.
    let key = ana.ask(Request::CreateRecoveryKey).await.as_str().unwrap().to_string();
    assert_eq!(key.len(), 64);
    assert_eq!(ana.refused(Request::CreateRecoveryKey).await, "refused");
    let group = ana.ask(Request::CreateGroup).await.as_str().unwrap().to_string();
    let bruno_id = ana.ask(Request::Lookup(bruno_is)).await.as_str().unwrap().to_string();
    ana.ask(Request::AddUser { group: group.clone(), user_id: bruno_id }).await;
    bruno.event("joined").await;
    ana.ask(Request::Send { group: group.clone(), message: text("antes de perderla") }).await;
    assert_eq!(bruno.event("messages").await["messages"][0]["text"], "antes de perderla");

    // The computer is gone, and with it everything it held. The new one is the same user with no database.
    let old_device = ana.status["deviceId"].clone();
    ana.session.take().unwrap().stop().await;
    let new = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    assert_eq!(new.start().await.status["state"], "needsApproval");
    // A wrong key brings nothing back and leaves nothing behind.
    let wrong = new.try_start(Some("00".repeat(32))).await.err().expect("no such backup");
    assert_eq!(wrong.code, "recoveryKey");
    assert_eq!(new.try_start(Some("zz".into())).await.err().expect("not a key").code, "recoveryKey");

    let mut back = new.start_with(key.clone()).await;
    assert_eq!(back.status["state"], "ready");
    assert_eq!(back.status["restored"], json!({ "groups": 1, "skipped": 0 }));
    assert_eq!(back.user_id(), ana.user_id());
    assert_ne!(back.status["deviceId"], old_device);
    assert_eq!(back.ask(Request::Groups).await[0]["id"], *group);
    // It is in the backup now: asking for another key is refused.
    assert_eq!(back.refused(Request::CreateRecoveryKey).await, "refused");

    // Bruno sees an ordinary new device, and they talk as before.
    back.ask(Request::Send { group: group.clone(), message: text("estoy de vuelta") }).await;
    assert_eq!(bruno.event("messages").await["messages"][0]["text"], "estoy de vuelta");
    bruno.ask(Request::Send { group: group.clone(), message: text("que bueno") }).await;
    assert_eq!(back.event("messages").await["messages"][0]["text"], "que bueno");

    // It is a personal device: it holds the identity key, so it approves one more computer.
    let home = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let request = home.start().await.status["request"].as_str().unwrap().to_string();
    back.ask(Request::ApproveDevice { request }).await;
    assert_eq!(home.start().await.status["state"], "ready");

    // The new computer keeps the backup up to date: the next loss is no worse than the first.
    let other_group = back.ask(Request::CreateGroup).await.as_str().unwrap().to_string();
    back.session.take().unwrap().stop().await;
    let next = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let again = next.start_with(key).await;
    assert!(again.ask(Request::Groups).await.as_array().unwrap().iter().any(|g| g["id"] == *other_group));
}

/// Ana with two groups that Bruno is in and a recovery key, and a new computer that has to restore them through
/// a cable that can be cut.
struct Coming {
    services: Services,
    cable: Cable,
    bruno: Running,
    _bruno_app: App,
    key: String,
    groups: [String; 2],
    lost_device: Value,
    new: App,
}

async fn lost_with_two_groups() -> Coming {
    let services = services().await;
    let cable = Cable::to(&services.delivery).await;
    let (ana_is, bruno_is) = (subject("ana"), subject("bruno"));
    let lost = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let bruno_app = App::new(config(&services.delivery, &services.directory), &services.host, &bruno_is);
    let (mut ana, mut bruno) = (lost.start().await, bruno_app.start().await);
    let key = ana.ask(Request::CreateRecoveryKey).await.as_str().unwrap().to_string();
    let bruno_id = ana.ask(Request::Lookup(bruno_is)).await.as_str().unwrap().to_string();
    let mut groups = Vec::new();
    for _ in 0..2 {
        let group = ana.ask(Request::CreateGroup).await.as_str().unwrap().to_string();
        ana.ask(Request::AddUser { group: group.clone(), user_id: bruno_id.clone() }).await;
        bruno.event("joined").await;
        groups.push(group);
    }
    let lost_device = ana.status["deviceId"].clone();
    ana.session.take().unwrap().stop().await;
    // Only the computer that comes back goes through the cable.
    let new = App::new(config(&cable.url, &services.directory), &services.host, &ana_is);
    let groups = [groups.remove(0), groups.remove(0)];
    Coming { services, cable, bruno, _bruno_app: bruno_app, key, groups, lost_device, new }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_restore_cut_between_groups_leaves_no_database_and_the_next_one_brings_every_group_back() {
    use sigilo_proto::frames::RequestType;

    let mut c = lost_with_two_groups().await;
    let objects = c.services.store.count("boxes/");
    // The link goes down when the third group is about to be asked for: the first two are joined, the third isn't.
    c.cable.cut_before(RequestType::GetGroupInfo, 3);
    let failed = c.new.try_start(Some(c.key.clone())).await.err().expect("the link was cut");
    assert_eq!(failed.code, "transport", "{}", failed.message);
    // No database is left that the next start could take for a computer that came back, and the backup wasn't touched.
    assert_eq!(std::fs::read_dir(c.new.dir.path()).unwrap().count(), 0);
    assert_eq!(c.services.store.count("boxes/"), objects);

    // The next try goes through the same cable and brings every group back.
    let mut back = c.new.start_with(c.key.clone()).await;
    assert_eq!(back.status["restored"], json!({ "groups": 2, "skipped": 0 }));
    assert_ne!(back.status["deviceId"], c.lost_device);
    // (The device the failed try added to the first group, which nobody will ever see again, stays there: it is
    // taken out when devices that are never seen are, which isn't done yet.)
    for group in &c.groups {
        let message = format!("de vuelta en {}", &group[..4]);
        back.ask(Request::Send { group: group.clone(), message: text(&message) }).await;
        assert_eq!(c.bruno.event("messages").await["messages"][0]["text"], message.as_str());
        c.bruno.ask(Request::Send { group: group.clone(), message: text("que bueno") }).await;
        assert_eq!(back.event("messages").await["messages"][0]["text"], "que bueno");
    }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_database_left_by_a_restore_that_never_finished_is_not_taken_for_a_computer_that_came_back() {
    let services = services().await;
    let app = App::new(config(&services.delivery, &services.directory), &services.host, &subject("ana"));
    let mut ana = app.start().await;
    let key = ana.ask(Request::CreateRecoveryKey).await.as_str().unwrap().to_string();
    let group = ana.ask(Request::CreateGroup).await.as_str().unwrap().to_string();
    let device = ana.status["deviceId"].clone();
    ana.session.take().unwrap().stop().await;

    // What a restore leaves when it is killed: a database that is there, and the note that it never finished.
    let database = std::fs::read_dir(app.dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|extension| extension == "db"))
        .unwrap();
    let mut marker = database.as_os_str().to_owned();
    marker.push(".restoring");
    std::fs::write(&marker, []).unwrap();

    // Without the recovery key it is a computer waiting to be approved, not the one it was: the database is gone.
    assert_eq!(app.start().await.status["state"], "needsApproval");
    // With it, everything comes back from the backup as a new device, and the note is gone.
    let back = app.start_with(key).await;
    assert_eq!(back.status["restored"], json!({ "groups": 1, "skipped": 0 }));
    assert_ne!(back.status["deviceId"], device);
    assert_eq!(back.ask(Request::Groups).await[0]["id"], *group);
    assert!(!std::path::Path::new(&marker).exists());
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_wrong_database_key_with_a_recovery_key_doesnt_get_a_real_database_deleted() {
    let services = services().await;
    let app = App::new(config(&services.delivery, &services.directory), &services.host, &subject("ana"));
    let mut ana = app.start().await;
    let key = ana.ask(Request::CreateRecoveryKey).await.as_str().unwrap().to_string();
    let device = ana.status["deviceId"].clone();
    ana.session.take().unwrap().stop().await;

    // The app asks for the database with another key (say, the OS key store was reset) and gives the recovery key:
    // the database can't be opened, so it looks like a computer to bring back, and it must not be touched.
    let other_key = Config::new(&services.delivery, &services.directory, |user| Ok([user[0] ^ 1; 32]));
    let (sender, _events) = mpsc::unbounded_channel::<Value>();
    let sink = Box::new(move |event| drop(sender.send(event)));
    let refused =
        Session::start(Arc::new(other_key), app.dir.path().to_path_buf(), app.token.clone(), Some(key), sink).await;
    assert!(refused.is_err());

    // With the right key again, it is the same computer, with what it had.
    let back = app.start().await;
    assert_eq!(back.status["state"], "ready");
    assert_eq!(back.status["deviceId"], device);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_restore_whose_link_is_closed_with_a_goodbye_halfway_fails_like_one_that_is_cut() {
    use sigilo_proto::frames::RequestType;

    let c = lost_with_two_groups().await;
    // The service shuts the link down as it is about to be asked for the last group: that one isn't skipped, the
    // whole restore fails and can be tried again.
    c.cable.close_before(RequestType::GetGroupInfo, 3);
    let failed = c.new.try_start(Some(c.key.clone())).await.err().expect("the link was closed");
    assert_eq!(failed.code, "transport", "{}", failed.message);
    assert_eq!(std::fs::read_dir(c.new.dir.path()).unwrap().count(), 0);
    let back = c.new.start_with(c.key.clone()).await;
    assert_eq!(back.status["restored"], json!({ "groups": 2, "skipped": 0 }));
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_restore_cut_after_a_group_was_joined_and_before_it_was_published_still_brings_it_back() {
    use sigilo_proto::frames::RequestType;

    let mut c = lost_with_two_groups().await;
    // The link goes down after the third group's commit is in the queue, and before the GroupInfo that goes with it.
    c.cable.cut_before(RequestType::PutGroupInfo, 3);
    let failed = c.new.try_start(Some(c.key.clone())).await.err().expect("the link was cut");
    assert_eq!(failed.code, "transport", "{}", failed.message);
    assert_eq!(std::fs::read_dir(c.new.dir.path()).unwrap().count(), 0);

    // Bruno reads the commit that got in and puts the GroupInfo the failed try never did, so that the next try is
    // built on the epoch the group is in: without it, that one loses to the commit that got in and the device is
    // left out of the group without a word.
    wait_for_members(&c.bruno, &c.groups[1], 3).await;
    let back = c.new.start_with(c.key.clone()).await;
    assert_eq!(back.status["restored"], json!({ "groups": 2, "skipped": 0 }));
    for group in &c.groups {
        let message = format!("de vuelta en {}", &group[..4]);
        back.ask(Request::Send { group: group.clone(), message: text(&message) }).await;
        assert_eq!(c.bruno.event("messages").await["messages"][0]["text"], message.as_str());
    }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_recovery_key_needs_a_user_with_something_to_come_back_to_and_a_device_that_holds_the_identity() {
    let services = services().await;
    let ana_is = subject("ana");
    let office = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let home = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    // A user who never had a device has nothing to come back to.
    let nobody = App::new(config(&services.delivery, &services.directory), &services.host, &subject("nadie"));
    assert_eq!(nobody.try_start(Some("00".repeat(32))).await.err().expect("nothing to restore").code, "refused");

    let ana = office.start().await;
    let waiting = home.start().await;
    ana.ask(Request::ApproveDevice { request: waiting.status["request"].as_str().unwrap().to_string() }).await;
    let second = home.start().await;
    // The second computer was approved, and was never given the identity key.
    assert_eq!(second.refused(Request::CreateRecoveryKey).await, "refused");
    ana.ask(Request::CreateRecoveryKey).await;
}

/// How many devices and people `group` has, as `who` sees it, once it is `members` (the commits take a moment).
async fn wait_for_members(who: &Running, group: &str, members: usize) {
    let wait = async {
        loop {
            let groups = who.ask(Request::Groups).await;
            let found = groups.as_array().unwrap().iter().find(|g| g["id"] == *group);
            if found.is_some_and(|g| g["members"].as_array().unwrap().len() == members) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), wait).await.unwrap_or_else(|_| panic!("never {members} members"));
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_revoked_computer_is_out_of_the_list_and_of_every_group_at_once() {
    let services = services().await;
    let (ana_is, bruno_is) = (subject("ana"), subject("bruno"));
    let (office, home) = (
        App::new(config(&services.delivery, &services.directory), &services.host, &ana_is),
        App::new(config(&services.delivery, &services.directory), &services.host, &ana_is),
    );
    let bruno_app = App::new(config(&services.delivery, &services.directory), &services.host, &bruno_is);
    let (ana, mut bruno) = (office.start().await, bruno_app.start().await);
    let group = ana.ask(Request::CreateGroup).await.as_str().unwrap().to_string();
    let bruno_id = ana.ask(Request::Lookup(bruno_is)).await.as_str().unwrap().to_string();
    ana.ask(Request::AddUser { group: group.clone(), user_id: bruno_id }).await;
    bruno.event("joined").await;
    let request = home.start().await.status["request"].as_str().unwrap().to_string();
    ana.ask(Request::ApproveDevice { request }).await;
    let mut second = home.start().await;
    second.event("joined").await;
    // Ana, her second computer and Bruno.
    wait_for_members(&bruno, &group, 3).await;

    // Each computer sees both, and which one it is.
    let (mine, other) = (ana.status["deviceId"].clone(), second.status["deviceId"].clone());
    for (who, current) in [(&ana, &mine), (&second, &other)] {
        let devices = who.ask(Request::Devices).await;
        let devices = devices.as_array().unwrap();
        assert_eq!(devices.len(), 2);
        assert_eq!(
            devices.iter().filter(|d| d["current"] == true).map(|d| &d["deviceId"]).collect::<Vec<_>>(),
            [current]
        );
    }

    // Only a device that holds the identity key revokes, and not the computer in use, nor one that isn't there.
    let revoke = |device: &Value| Request::RevokeDevice { device_id: device.as_str().unwrap().to_string() };
    assert_eq!(second.refused(revoke(&mine)).await, "refused");
    assert_eq!(ana.refused(revoke(&mine)).await, "refused");
    assert_eq!(ana.refused(Request::RevokeDevice { device_id: "00".repeat(16) }).await, "refused");

    ana.ask(revoke(&other)).await;
    assert_eq!(ana.ask(Request::Devices).await.as_array().unwrap().len(), 1);
    // The others see it go without waiting for their upkeep.
    wait_for_members(&bruno, &group, 2).await;
    ana.ask(Request::Send { group: group.clone(), message: text("sin la otra") }).await;
    assert_eq!(bruno.event("messages").await["messages"][0]["text"], "sin la otra");

    // The revoked computer is cut off from the group and told it was revoked, from two sides at once: the commit
    // and the directory. Either may come first.
    let heard = second.events(&["removed", "revoked"]).await;
    assert_eq!(heard[0]["group"], *group);
    // Signing in again is refused with a code of its own.
    second.session.take().unwrap().stop().await;
    assert_eq!(home.try_start(None).await.err().expect("revoked").code, "revoked");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_computer_revoked_while_it_was_off_is_refused_at_sign_in_before_it_reaches_anything() {
    let services = services().await;
    // The computer that will be revoked reaches the delivery service through a cable that counts its connections.
    let cable = Cable::to(&services.delivery).await;
    let (ana_is, bruno_is) = (subject("ana"), subject("bruno"));
    let office = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let home = App::new(config(&cable.url, &services.directory), &services.host, &ana_is);
    let bruno_app = App::new(config(&services.delivery, &services.directory), &services.host, &bruno_is);
    let (ana, mut bruno) = (office.start().await, bruno_app.start().await);
    let group = ana.ask(Request::CreateGroup).await.as_str().unwrap().to_string();
    ana.ask(Request::AddUser { group: group.clone(), user_id: bruno.user_id() }).await;
    bruno.event("joined").await;
    let request = home.start().await.status["request"].as_str().unwrap().to_string();
    ana.ask(Request::ApproveDevice { request }).await;
    let mut second = home.start().await;
    second.event("joined").await;
    wait_for_members(&bruno, &group, 3).await;
    let other = second.status["deviceId"].as_str().unwrap().to_string();

    // The computer goes off, and only then is it revoked. The group moves on without it.
    second.session.take().unwrap().stop().await;
    let before = cable.links.lock().unwrap().len();
    assert!(before > 0, "it did connect while it was on");
    ana.ask(Request::RevokeDevice { device_id: other }).await;
    wait_for_members(&bruno, &group, 2).await;

    // Back on, it is refused before it reaches anything. `start` is called here to keep the channel of events.
    let (sender, mut events) = mpsc::unbounded_channel::<Value>();
    let sink = Box::new(move |event| drop(sender.send(event)));
    let refused =
        Session::start(home.config.clone(), home.dir.path().to_path_buf(), home.token.clone(), None, sink).await;
    assert_eq!(refused.err().expect("revoked").code, "revoked");
    // No event was told and nothing is left running that could tell one later.
    let end = tokio::time::timeout(Duration::from_secs(5), events.recv()).await.expect("the channel is let go");
    assert!(end.is_none(), "{end:?}");
    // It never connected to the delivery service: no mailbox, token, KeyPackages or self group.
    assert_eq!(cable.links.lock().unwrap().len(), before);
}

/// Forwards to the delivery service until cut.
struct Cable {
    url: String,
    links: Arc<Mutex<Vec<JoinHandle<()>>>>,
    /// How many more connections it lets through.
    room: Arc<AtomicUsize>,
    /// Cuts the link once, when the client is about to send the `n`th request of a type ([`Cable::cut_before`]).
    fuse: Arc<Mutex<Option<Fuse>>>,
}

/// The request type to cut before, how many of them to let through first plus one, and whether the cut says
/// goodbye (a WebSocket close frame) or just drops the link.
type Fuse = (u8, usize, bool);

/// The type of the request a client's WebSocket frame holds: its payload is the request ID (8 bytes) and then the
/// type, and a client masks it.
///
/// shortcut: it reads the first bytes of what the client wrote, which is the start of a frame for the small
/// requests the tests cut before; upgrade it if a test cuts before one big enough to arrive in pieces.
fn request_type(chunk: &[u8]) -> Option<u8> {
    // Binary frames only: the HTTP upgrade that starts a connection begins with "GET".
    if chunk.first()? & 0x0f != 2 {
        return None;
    }
    let head = 2 + match chunk.get(1)? & 0x7f {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    let mask = chunk.get(head..head + 4)?;
    // Byte 8 of the payload: 8 is a multiple of 4, so it is masked with the first byte of the mask.
    Some(chunk.get(head + 4 + 8)? ^ mask[0])
}

/// Whether this is the request the fuse waits for, and if so whether the cut is a polite one.
fn cut_here(fuse: &Mutex<Option<Fuse>>, chunk: &[u8]) -> Option<bool> {
    let mut fuse = fuse.lock().unwrap();
    let polite = match fuse.as_mut() {
        Some((kind, left, polite)) if request_type(chunk) == Some(*kind) => {
            *left -= 1;
            (*left == 0).then_some(*polite)
        }
        _ => None,
    };
    if polite.is_some() {
        *fuse = None;
    }
    polite
}

impl Cable {
    async fn to(delivery: &str) -> Self {
        let server = delivery.trim_start_matches("ws://").trim_end_matches("/v0/ws").to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v0/ws", listener.local_addr().unwrap());
        let links: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();
        let open = links.clone();
        let room = Arc::new(AtomicUsize::new(usize::MAX));
        let gate = room.clone();
        let fuse: Arc<Mutex<Option<Fuse>>> = Arc::default();
        let burnt = fuse.clone();
        tokio::spawn(async move {
            while let Ok((near, _)) = listener.accept().await {
                // Past the room it has, a connection is closed at once: the client sees the service gone.
                if gate.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_err() {
                    continue;
                }
                let (server, fuse) = (server.clone(), burnt.clone());
                open.lock().unwrap().push(tokio::spawn(async move {
                    let far = TcpStream::connect(server).await.unwrap();
                    let ((mut from_client, mut to_client), (mut from_server, mut to_server)) =
                        (near.into_split(), far.into_split());
                    // The request that trips the fuse never reaches the service, and the link closes.
                    let up = async {
                        let mut chunk = vec![0u8; 1 << 16];
                        loop {
                            let n = from_client.read(&mut chunk).await.unwrap_or(0);
                            if n == 0 {
                                return false;
                            }
                            if let Some(polite) = cut_here(&fuse, &chunk[..n]) {
                                return polite;
                            }
                            if to_server.write_all(&chunk[..n]).await.is_err() {
                                return false;
                            }
                        }
                    };
                    let polite = tokio::select! {
                        polite = up => polite,
                        _ = tokio::io::copy(&mut from_server, &mut to_client) => false,
                    };
                    if polite {
                        // A close frame with nothing in it, as the service sends when it shuts down.
                        let _ = to_client.write_all(&[0x88, 0x00]).await;
                        let _ = to_client.shutdown().await;
                    }
                }));
            }
        });
        Self { url, links, room, fuse }
    }

    /// Lets `connections` more through, and none after them until [`Cable::open`].
    fn allow(&self, connections: usize) {
        self.room.store(connections, Ordering::SeqCst);
    }

    fn open(&self) {
        self.allow(usize::MAX);
    }

    /// Cuts the link, once, just before the client sends the `nth` request of this type from now on: the service
    /// has answered every request before it and never hears that one.
    fn cut_before(&self, kind: sigilo_proto::frames::RequestType, nth: usize) {
        *self.fuse.lock().unwrap() = Some((kind as u8, nth, false));
    }

    /// Like [`Cable::cut_before`], but the link is closed with a goodbye and not dropped.
    fn close_before(&self, kind: sigilo_proto::frames::RequestType, nth: usize) {
        *self.fuse.lock().unwrap() = Some((kind as u8, nth, true));
    }

    fn cut(&self) {
        self.links.lock().unwrap().drain(..).for_each(|link| link.abort());
    }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_dropped_connection_comes_back_and_nothing_is_lost() {
    let services = services().await;
    let cable = Cable::to(&services.delivery).await;
    let (ana_is, bruno_is) = (subject("ana"), subject("bruno"));
    let ana_app = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let bruno_app = App::new(config(&cable.url, &services.directory), &services.host, &bruno_is);
    let (ana, mut bruno) = (ana_app.start().await, bruno_app.start().await);
    let group = ana.ask(Request::CreateGroup).await.as_str().unwrap().to_string();
    ana.ask(Request::AddUser { group: group.clone(), user_id: bruno.user_id() }).await;
    bruno.event("joined").await;

    cable.cut();
    ana.ask(Request::Send { group: group.clone(), message: text("mientras no estabas") }).await;
    bruno.event("offline").await;
    bruno.event("online").await;
    assert_eq!(bruno.event("messages").await["messages"][0]["text"], "mientras no estabas");
    // And it keeps listening.
    ana.ask(Request::Send { group, message: text("volviste") }).await;
    assert_eq!(bruno.event("messages").await["messages"][0]["text"], "volviste");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn where_a_mailbox_and_a_group_cost_a_token_the_session_fetches_them() {
    let services = token_services(64).await;
    let directory_url = {
        let host = &services.host;
        let config = sigilo_directory::Config::new(
            "sigilo".into(),
            host.jwks(),
            host.hmac_key.clone(),
            host.removal_key.clone(),
        );
        let router = sigilo_directory::app(services.pool.clone(), config).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        url
    };
    let app = |min_age_seconds| {
        let mut config = config(&services.delivery, &directory_url);
        config.issuer = Some(IssuerConfig {
            url: services.issuer.clone(),
            issuer_name: ISSUER_NAME.into(),
            origin_name: ORIGIN_NAME.into(),
            min_age_seconds,
        });
        App::new(config, &services.host, &subject("ana"))
    };
    let ready = app(Some(0));
    ready.start().await.ask(Request::CreateGroup).await;
    // With the hour the SDK waits, the session is up and says why it can't yet.
    let new = app(None);
    let waiting = new.start().await;
    assert_eq!(waiting.status["state"], "ready");
    assert_eq!(waiting.refused(Request::CreateGroup).await, "noToken");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_changed_recovery_key_closes_the_old_one_and_the_user_types_the_new_where_nobody_can_send_it() {
    let services = services().await;
    let ana_is = subject("ana");
    let office = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let mut ana = office.start().await;
    let old = ana.ask(Request::CreateRecoveryKey).await.as_str().unwrap().to_string();
    let group = ana.ask(Request::CreateGroup).await.as_str().unwrap().to_string();

    // A second personal computer, brought back with the old key, and a third that was only approved.
    let home = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let mut second = home.start_with(old.clone()).await;
    let terminal = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let waiting = terminal.start().await;
    ana.ask(Request::ApproveDevice { request: waiting.status["request"].as_str().unwrap().to_string() }).await;
    let approved = terminal.start().await;
    // Only a computer that holds the identity key and reads the backup can change its key.
    assert_eq!(approved.refused(Request::ChangeRecoveryKey).await, "refused");
    assert_eq!(ana.refused(Request::UseRecoveryKey { key: "zz".into() }).await, "recoveryKey");

    let changed = ana.ask(Request::ChangeRecoveryKey).await;
    let new = changed["key"].as_str().unwrap().to_string();
    assert_eq!((new.len(), changed["oldBackupDeleted"].clone()), (64, json!(true)));
    assert_ne!(new, old);
    // Nobody is left that could send it.
    ana.session.take().unwrap().stop().await;

    // The old key opens nothing now.
    let next = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    assert_eq!(next.try_start(Some(old.clone())).await.err().expect("closed").code, "recoveryKey");

    // The computer that kept writing to the old backup is told once, and writes to the new one after the key is typed.
    let lost_group = second.ask(Request::CreateGroup).await.as_str().unwrap().to_string();
    second.event("backupClosed").await;
    assert_eq!(second.refused(Request::UseRecoveryKey { key: old }).await, "recoveryKey");
    second.ask(Request::UseRecoveryKey { key: new.clone() }).await;
    let last = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let after = last.start_with(new).await;
    let ids: Vec<Value> =
        after.ask(Request::Groups).await.as_array().unwrap().iter().map(|g| g["id"].clone()).collect();
    assert!(ids.contains(&json!(lost_group)) && ids.contains(&json!(group)), "{ids:?}");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_computer_left_on_the_old_backup_gets_the_new_access_from_the_others_on_its_own() {
    let services = services().await;
    let ana_is = subject("ana");
    let office = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let ana = office.start().await;
    let old = ana.ask(Request::CreateRecoveryKey).await.as_str().unwrap().to_string();
    let home = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let mut second = home.start_with(old.clone()).await;

    let new = ana.ask(Request::ChangeRecoveryKey).await["key"].as_str().unwrap().to_string();
    // The second computer finds the backup closed, asks, and Ana's computer answers: nobody types anything.
    let lost_group = second.ask(Request::CreateGroup).await.as_str().unwrap().to_string();
    second.event("backupClosed").await;
    second.event("backupReopened").await;
    // What it wrote after the answer is in the new backup, and it writes there again.
    let again = second.ask(Request::CreateGroup).await.as_str().unwrap().to_string();
    let last = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let after = last.start_with(new).await;
    let ids: Vec<Value> =
        after.ask(Request::Groups).await.as_array().unwrap().iter().map(|g| g["id"].clone()).collect();
    assert!(ids.contains(&json!(lost_group)) && ids.contains(&json!(again)), "{ids:?}");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn an_approved_computer_gets_the_identity_key_when_the_user_says_it_is_a_personal_one() {
    let services = services().await;
    let ana_is = subject("ana");
    let office = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let home = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let mut ana = office.start().await;
    let waiting = home.start().await;
    let request = waiting.status["request"].as_str().unwrap().to_string();
    ana.ask(Request::ApproveDevice { request }).await;
    let mut second = home.start().await;
    let device = second.status["deviceId"].as_str().unwrap().to_string();

    // An approved computer holds no identity key: it can't revoke, and can't give it either.
    let lost = ana.status["deviceId"].as_str().unwrap().to_string();
    assert_eq!(second.refused(Request::RevokeDevice { device_id: lost.clone() }).await, "refused");
    assert_eq!(second.refused(Request::SendIdentityKey { device_id: device.clone() }).await, "refused");
    // It asks (before its group of computers may exist: that is tried again on its own), and Ana is told once.
    second.ask(Request::RequestIdentityKey).await;
    assert_eq!(ana.event("identityRequested").await["deviceId"], *device);
    // Not a computer that asked.
    assert_eq!(ana.refused(Request::SendIdentityKey { device_id: "09".repeat(16) }).await, "refused");
    ana.ask(Request::SendIdentityKey { device_id: device.clone() }).await;
    second.event("identityKeyReceived").await;

    // Now it is a trusted computer: it can do what only one that holds the identity key can.
    assert_eq!(second.ask(Request::RevokeDevice { device_id: lost }).await, Value::Null);
    assert_eq!(second.refused(Request::RequestIdentityKey).await, "refused");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_request_for_the_identity_key_waits_in_the_group_for_a_trusted_computer_that_is_off() {
    let services = services().await;
    let ana_is = subject("ana");
    let office = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let home = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let mut ana = office.start().await;
    // An ordinary group first: the approved computer is let into it only once it is in the self group.
    ana.ask(Request::CreateGroup).await;
    let request = home.start().await.status["request"].as_str().unwrap().to_string();
    ana.ask(Request::ApproveDevice { request }).await;
    let mut second = home.start().await;
    let device = second.status["deviceId"].as_str().unwrap().to_string();
    second.event("joined").await;
    // The only trusted computer goes off; then the other one asks once, and goes off too: no retry can come.
    ana.session.take().unwrap().stop().await;
    second.ask(Request::RequestIdentityKey).await;
    second.session.take().unwrap().stop().await;

    // The trusted computer is back: it hears the request that waited, and answers it.
    let mut ana = office.start().await;
    assert_eq!(ana.event("identityRequested").await["deviceId"], *device);
    ana.ask(Request::SendIdentityKey { device_id: device.clone() }).await;
    // The answer waits too: the asking computer opens it with the key it kept, without asking again.
    let mut second = home.start().await;
    second.event("identityKeyReceived").await;
    assert_eq!(second.refused(Request::RequestIdentityKey).await, "refused");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_computer_the_user_said_no_to_stops_asking_and_is_not_shown_again_until_it_asks_anew() {
    // Reading every 50 ms is more than the delivery service lets one queue do in a minute.
    let limits = sigilo_server::Limits {
        queue_reads_per_minute: 1_000_000,
        mailbox_reads_per_minute: 1_000_000,
        ..sigilo_server::Limits::default()
    };
    let services = services_with(limits, None).await;
    let ana_is = subject("ana");
    // Asking again takes 1.5 s here, and then 3, 6...
    let poll = Duration::from_millis(50);
    let office = App::with_poll(config(&services.delivery, &services.directory), &services.host, &ana_is, poll);
    let home = App::with_poll(config(&services.delivery, &services.directory), &services.host, &ana_is, poll);
    let mut ana = office.start().await;
    let request = home.start().await.status["request"].as_str().unwrap().to_string();
    ana.ask(Request::ApproveDevice { request }).await;
    let mut second = home.start().await;
    let device = second.status["deviceId"].as_str().unwrap().to_string();
    second.ask(Request::RequestIdentityKey).await;
    assert_eq!(ana.event("identityRequested").await["deviceId"], *device);

    // Ana says no: the computer is told, and the request is gone from her side.
    ana.ask(Request::DeclineIdentityKey { device_id: device.clone() }).await;
    second.event("identityDeclined").await;
    assert_eq!(ana.refused(Request::DeclineIdentityKey { device_id: device.clone() }).await, "refused");
    assert_eq!(ana.refused(Request::SendIdentityKey { device_id: device.clone() }).await, "refused");
    // It doesn't ask again: it would have, three times, in this time.
    ana.silence("identityRequested", Duration::from_secs(8)).await;

    // The user changes their mind: the computer asks anew, and that is a new question.
    second.ask(Request::RequestIdentityKey).await;
    assert_eq!(ana.event("identityRequested").await["deviceId"], *device);
    ana.ask(Request::SendIdentityKey { device_id: device }).await;
    second.event("identityKeyReceived").await;
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_no_that_came_while_nobody_was_listening_is_told_when_the_application_connects_again() {
    let limits = sigilo_server::Limits {
        queue_reads_per_minute: 1_000_000,
        mailbox_reads_per_minute: 1_000_000,
        ..sigilo_server::Limits::default()
    };
    let services = services_with(limits, None).await;
    let ana_is = subject("ana");
    let poll = Duration::from_millis(50);
    let office = App::with_poll(config(&services.delivery, &services.directory), &services.host, &ana_is, poll);
    let home = App::with_poll(config(&services.delivery, &services.directory), &services.host, &ana_is, poll);
    let mut ana = office.start().await;
    let request = home.start().await.status["request"].as_str().unwrap().to_string();
    ana.ask(Request::ApproveDevice { request }).await;
    let mut second = home.start().await;
    let device = second.status["deviceId"].as_str().unwrap().to_string();
    second.ask(Request::RequestIdentityKey).await;
    assert_eq!(ana.event("identityRequested").await["deviceId"], *device);

    // The window of the second computer is gone: what its session says goes nowhere. Ana says no, and the session reads
    // it all the same.
    second.events = mpsc::unbounded_channel().1;
    ana.ask(Request::DeclineIdentityKey { device_id: device.clone() }).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    second.session.take().unwrap().stop().await;

    // The window is back and connects again: the no is told, once in that session.
    let mut back = home.start().await;
    back.event("identityDeclined").await;
    back.silence("identityDeclined", Duration::from_secs(1)).await;

    // Asking anew takes it away: the connection after that has nothing to hear.
    back.ask(Request::RequestIdentityKey).await;
    back.session.take().unwrap().stop().await;
    let mut next = home.start().await;
    next.silence("identityDeclined", Duration::from_secs(2)).await;
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn what_a_computer_answered_before_a_request_that_failed_is_told_to_the_application() {
    let services = services().await;
    let cable = Cable::to(&services.delivery).await;
    let ana_is = subject("ana");
    let office = App::new(config(&cable.url, &services.directory), &services.host, &ana_is);
    let mut ana = office.start().await;
    let old = ana.ask(Request::CreateRecoveryKey).await.as_str().unwrap().to_string();
    // A second personal computer, which stays on the old backup, and a third that was only approved.
    let home = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let mut second = home.start_with(old).await;
    let terminal = App::new(config(&services.delivery, &services.directory), &services.host, &ana_is);
    let request = terminal.start().await.status["request"].as_str().unwrap().to_string();
    ana.ask(Request::ApproveDevice { request }).await;
    let approved = terminal.start().await;
    let asked = approved.status["deviceId"].as_str().unwrap().to_string();
    // Long enough for Ana's computer to put the approved one in the group of her computers, which it does on its own.
    tokio::time::sleep(Duration::from_secs(3)).await;
    ana.ask(Request::ChangeRecoveryKey).await;

    // Ana's computer loses the service for a while. In the meantime the approved one asks for the identity key, and the
    // second finds its backup closed and asks for the new access: two requests in the group, in that order.
    cable.allow(0);
    cable.cut();
    ana.event("offline").await;
    approved.ask(Request::RequestIdentityKey).await;
    second.ask(Request::CreateGroup).await;
    second.event("backupClosed").await;
    tokio::time::sleep(Duration::from_secs(1)).await;

    // It is back, and the service goes again at the first thing it publishes, which is the answer to the second.
    while ana.events.try_recv().is_ok() {}
    cable.cut_before(sigilo_proto::frames::RequestType::Publish, 1);
    cable.open();
    let seen = ana.until("offline").await;
    // What it answered before the one that failed is told before the connection is seen to be gone.
    let told = seen.iter().position(|e| e["type"] == "identityRequested" && e["deviceId"] == *asked);
    assert!(told.is_some_and(|at| at + 1 < seen.len()), "{seen:?}");

    // The one that failed isn't tried again, and the second computer asks again: that one is answered.
    second.event("backupReopened").await;
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_no_from_one_trusted_computer_takes_the_request_off_the_others() {
    let services = services().await;
    let ana_is = subject("ana");
    let poll = Duration::from_millis(50);
    let new_app = || App::with_poll(config(&services.delivery, &services.directory), &services.host, &ana_is, poll);
    let (office, laptop, home) = (new_app(), new_app(), new_app());
    let mut ana = office.start().await;
    let request = laptop.start().await.status["request"].as_str().unwrap().to_string();
    ana.ask(Request::ApproveDevice { request }).await;
    let mut second = laptop.start().await;
    second.ask(Request::RequestIdentityKey).await;
    ana.event("identityRequested").await;
    ana.ask(Request::SendIdentityKey { device_id: second.status["deviceId"].as_str().unwrap().to_string() }).await;
    second.event("identityKeyReceived").await;

    // A third computer asks, both trusted ones are asked, and when Ana says no the other one doesn't keep it.
    let request = home.start().await.status["request"].as_str().unwrap().to_string();
    ana.ask(Request::ApproveDevice { request }).await;
    let mut third = home.start().await;
    let device = third.status["deviceId"].as_str().unwrap().to_string();
    third.ask(Request::RequestIdentityKey).await;
    ana.event("identityRequested").await;
    second.event("identityRequested").await;
    ana.ask(Request::DeclineIdentityKey { device_id: device.clone() }).await;
    third.event("identityDeclined").await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(second.refused(Request::SendIdentityKey { device_id: device }).await, "refused");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_request_that_was_on_its_way_when_the_user_said_no_is_not_shown() {
    let limits = sigilo_server::Limits {
        queue_reads_per_minute: 1_000_000,
        mailbox_reads_per_minute: 1_000_000,
        ..sigilo_server::Limits::default()
    };
    let services = services_with(limits, None).await;
    let ana_is = subject("ana");
    // A request is 'on its way' for thirty polls (4.5 s here): a loaded machine takes a while to read it.
    let poll = Duration::from_millis(150);
    let office = App::with_poll(config(&services.delivery, &services.directory), &services.host, &ana_is, poll);
    let home = App::with_poll(config(&services.delivery, &services.directory), &services.host, &ana_is, poll);
    let mut ana = office.start().await;
    let request = home.start().await.status["request"].as_str().unwrap().to_string();
    ana.ask(Request::ApproveDevice { request }).await;
    let mut second = home.start().await;
    let device = second.status["deviceId"].as_str().unwrap().to_string();
    second.ask(Request::RequestIdentityKey).await;
    ana.event("identityRequested").await;
    ana.ask(Request::DeclineIdentityKey { device_id: device.clone() }).await;
    second.event("identityDeclined").await;

    // It asks anew at once, as a retry that left before it read the no would: Ana isn't asked again for a while,
    // and is when the computer asks again after that.
    second.ask(Request::RequestIdentityKey).await;
    ana.silence("identityRequested", Duration::from_millis(500)).await;
    assert_eq!(ana.event("identityRequested").await["deviceId"], *device);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_no_takes_away_the_request_that_was_on_its_way_and_not_the_one_after_it() {
    let limits = sigilo_server::Limits {
        queue_reads_per_minute: 1_000_000,
        mailbox_reads_per_minute: 1_000_000,
        ..sigilo_server::Limits::default()
    };
    let services = services_with(limits, None).await;
    let ana_is = subject("ana");
    let poll = Duration::from_millis(50);
    let office = App::with_poll(config(&services.delivery, &services.directory), &services.host, &ana_is, poll);
    let home = App::with_poll(config(&services.delivery, &services.directory), &services.host, &ana_is, poll);
    let mut ana = office.start().await;
    let request = home.start().await.status["request"].as_str().unwrap().to_string();
    ana.ask(Request::ApproveDevice { request }).await;
    let mut second = home.start().await;
    let device = second.status["deviceId"].as_str().unwrap().to_string();
    second.ask(Request::RequestIdentityKey).await;
    ana.event("identityRequested").await;
    ana.ask(Request::DeclineIdentityKey { device_id: device.clone() }).await;
    second.event("identityDeclined").await;

    // The computer asks twice at once: the first is the one that left before it read the no, and the second is
    // the user changing their mind, and is shown now and not when the five minutes of a no have gone.
    second.ask(Request::RequestIdentityKey).await;
    second.ask(Request::RequestIdentityKey).await;
    // Sooner than the computer's own retry (1.5 s here) would bring it.
    let shown = tokio::time::timeout(Duration::from_secs(1), ana.event("identityRequested")).await;
    assert_eq!(shown.expect("shown at once")["deviceId"], *device);
}

/// Ana (who made the group, and is the only one who may let anybody in) and Bruno, whose backup keeps the key a
/// group had before Ana took Carla out: a computer that comes back from it can't enter that group by itself.
struct Locked {
    services: Services,
    ana: Running,
    /// Keeps Ana's folder.
    _ana_app: App,
    bruno_is: String,
    bruno_id: String,
    group: String,
    key: String,
}

async fn locked_out() -> Locked {
    let services = services().await;
    let (ana_is, bruno_is, carla_is) = (subject("ana"), subject("bruno"), subject("carla"));
    let new_app = |who: &String| App::new(config(&services.delivery, &services.directory), &services.host, who);
    let (ana_app, bruno_app, carla_app) = (new_app(&ana_is), new_app(&bruno_is), new_app(&carla_is));
    let (ana, mut bruno, mut carla) = (ana_app.start().await, bruno_app.start().await, carla_app.start().await);
    let group = ana.ask(Request::CreateGroup).await.as_str().unwrap().to_string();
    let bruno_id = ana.ask(Request::Lookup(bruno_is.clone())).await.as_str().unwrap().to_string();
    ana.ask(Request::AddUser { group: group.clone(), user_id: bruno_id.clone() }).await;
    bruno.event("joined").await;
    let key = bruno.ask(Request::CreateRecoveryKey).await.as_str().unwrap().to_string();
    // Making a group writes everything to the backup, the group Ana made included.
    bruno.ask(Request::CreateGroup).await;
    bruno.session.take().unwrap().stop().await;

    // The group moves on with a new key while Bruno's backup keeps the old one: Carla comes and is taken out.
    let carla_id = ana.ask(Request::Lookup(carla_is)).await.as_str().unwrap().to_string();
    ana.ask(Request::AddUser { group: group.clone(), user_id: carla_id.clone() }).await;
    carla.event("joined").await;
    ana.ask(Request::RemoveUser { group: group.clone(), user_id: carla_id }).await;
    Locked { services, ana, _ana_app: ana_app, bruno_is, bruno_id, group, key }
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_group_the_backup_can_not_bring_back_asks_to_be_let_in_and_a_member_does_when_the_user_says_so() {
    let mut s = locked_out().await;
    let (group, services) = (s.group.clone(), &s.services);

    // Bruno comes back on a new computer: two groups in the backup, one it can't enter by itself.
    let new = App::new(config(&services.delivery, &services.directory), &services.host, &s.bruno_is);
    let mut back = new.start_with(s.key.clone()).await;
    assert_eq!(back.status["restored"], json!({ "groups": 1, "skipped": 1 }));
    let device = back.status["deviceId"].as_str().unwrap().to_string();

    // It asked on its own. Ana is told who asks, and nothing is added until she says so. The request doesn't go to
    // the application as a message on its way.
    let mut seen = s.ana.until("joinRequested").await;
    let asked = seen.pop().unwrap();
    assert!(seen.iter().all(|e| e["type"] != "messages"), "{seen:?}");
    assert_eq!(
        (&asked["group"], &asked["userId"], &asked["deviceId"]),
        (&json!(group), &json!(s.bruno_id), &json!(device))
    );
    assert_eq!(asked["replaces"], json!([]));
    // Told once: the next upkeeps don't say it again while it waits.
    tokio::time::sleep(Duration::from_secs(1)).await;
    while let Ok(event) = s.ana.events.try_recv() {
        assert_ne!(event["type"], "joinRequested", "{event}");
    }
    assert_eq!(
        s.ana.refused(Request::AcceptJoinRequest { group: group.clone(), device_id: "09".repeat(16) }).await,
        "refused"
    );
    s.ana.ask(Request::AcceptJoinRequest { group: group.clone(), device_id: device.clone() }).await;
    assert_eq!(back.event("joined").await["group"], *group);
    s.ana.ask(Request::Send { group: group.clone(), message: text("bienvenido") }).await;
    assert_eq!(back.event("messages").await["messages"][0]["text"], "bienvenido");
    // Answered: it is gone, and answering again is refused.
    assert_eq!(s.ana.refused(Request::AcceptJoinRequest { group, device_id: device }).await, "refused");
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_request_the_plugin_could_not_send_goes_out_when_it_starts_again() {
    let mut s = locked_out().await;
    // The restore gets the one connection it needs; the session that follows finds the service gone.
    let cable = Cable::to(&s.services.delivery).await;
    let new = App::new(config(&cable.url, &s.services.directory), &s.services.host, &s.bruno_is);
    cable.allow(1);
    let mut first = new.start_with(s.key.clone()).await;
    assert_eq!(first.status["restored"], json!({ "groups": 1, "skipped": 1 }));
    let device = first.status["deviceId"].clone();
    tokio::time::sleep(Duration::from_secs(1)).await;
    while let Ok(event) = s.ana.events.try_recv() {
        assert_ne!(event["type"], "joinRequested", "nothing could have been sent: {event}");
    }
    first.session.take().unwrap().stop().await;

    // The service is back, and the same computer, with what it kept, asks.
    cable.open();
    let mut again = new.start().await;
    assert_eq!(again.status["deviceId"], device);
    assert!(again.status.get("restored").is_none());
    let asked = s.ana.event("joinRequested").await;
    assert_eq!((&asked["group"], &asked["deviceId"]), (&json!(s.group), &device));
    s.ana
        .ask(Request::AcceptJoinRequest { group: s.group.clone(), device_id: device.as_str().unwrap().to_string() })
        .await;
    assert_eq!(again.event("joined").await["group"], *s.group);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_request_waiting_for_an_answer_is_told_again_when_the_member_starts_again() {
    let mut s = locked_out().await;
    let new = App::new(config(&s.services.delivery, &s.services.directory), &s.services.host, &s.bruno_is);
    let mut back = new.start_with(s.key.clone()).await;
    let device = back.status["deviceId"].as_str().unwrap().to_string();
    s.ana.event("joinRequested").await;

    // Ana closes the application without answering, and opens it again: the request waited, and she is told again.
    s.ana.session.take().unwrap().stop().await;
    let mut ana = s._ana_app.start().await;
    assert_eq!(ana.event("joinRequested").await["deviceId"], *device);
    ana.ask(Request::AcceptJoinRequest { group: s.group.clone(), device_id: device }).await;
    assert_eq!(back.event("joined").await["group"], *s.group);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_request_nobody_answers_is_sent_again_and_then_given_up() {
    let mut s = locked_out().await;
    let mut cfg = config(&s.services.delivery, &s.services.directory);
    cfg.knock_every = Some(Duration::from_secs(1));
    let new = App::new(cfg, &s.services.host, &s.bruno_is);
    let started = Instant::now();
    let mut back = new.start_with(s.key.clone()).await;
    let device = back.status["deviceId"].as_str().unwrap().to_string();

    // Ana is told once, whatever the number of knocks, and doesn't answer.
    s.ana.event("joinRequested").await;
    let given_up = back.event("joinUnanswered").await;
    assert_eq!(given_up["queue"].as_str().unwrap().len(), 32);
    // Six knocks, one second apart: the first at once, the last after five.
    assert!(started.elapsed() >= Duration::from_secs(5), "{:?}", started.elapsed());
    while let Ok(event) = s.ana.events.try_recv() {
        assert_ne!(event["type"], "joinRequested", "told again: {event}");
    }
    // Giving up doesn't close the door: a member who says yes later still lets it in.
    s.ana.ask(Request::AcceptJoinRequest { group: s.group.clone(), device_id: device }).await;
    assert_eq!(back.event("joined").await["group"], *s.group);
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_group_nobody_let_the_computer_into_is_told_again_when_the_application_connects_again() {
    let mut s = locked_out().await;
    let mut cfg = config(&s.services.delivery, &s.services.directory);
    cfg.knock_every = Some(Duration::from_secs(1));
    let new = App::new(cfg, &s.services.host, &s.bruno_is);
    let mut back = new.start_with(s.key.clone()).await;
    let device = back.status["deviceId"].as_str().unwrap().to_string();
    s.ana.event("joinRequested").await;

    // Told once in a session, whatever the number of upkeeps after it.
    let given_up = back.event("joinUnanswered").await;
    back.silence("joinUnanswered", Duration::from_secs(2)).await;

    // The window reloads and connects again: the application may not have been listening, so it is told again.
    back.session.take().unwrap().stop().await;
    let mut again = new.start().await;
    assert_eq!(again.event("joinUnanswered").await["queue"], given_up["queue"]);

    // Once the computer is in the group, it isn't told any more.
    s.ana.ask(Request::AcceptJoinRequest { group: s.group.clone(), device_id: device }).await;
    assert_eq!(again.event("joined").await["group"], *s.group);
    again.session.take().unwrap().stop().await;
    let mut last = new.start().await;
    last.silence("joinUnanswered", Duration::from_secs(2)).await;
}

#[tokio::test]
#[ignore = "needs Postgres: set SIGILO_TEST_DATABASE_URL"]
async fn a_request_the_user_declined_is_not_asked_again() {
    let mut s = locked_out().await;
    let mut cfg = config(&s.services.delivery, &s.services.directory);
    cfg.knock_every = Some(Duration::from_secs(1));
    let new = App::new(cfg, &s.services.host, &s.bruno_is);
    let mut back = new.start_with(s.key.clone()).await;
    let device = back.status["deviceId"].as_str().unwrap().to_string();
    s.ana.event("joinRequested").await;
    s.ana.ask(Request::DeclineJoinRequest { group: s.group.clone(), device_id: device }).await;

    // All six knocks go out; each would have shown the request again, if the no weren't kept.
    back.event("joinUnanswered").await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    while let Ok(event) = s.ana.events.try_recv() {
        assert_ne!(event["type"], "joinRequested", "asked again: {event}");
    }
    assert!(!back.ask(Request::Groups).await.as_array().unwrap().iter().any(|g| g["id"] == *s.group));
}
