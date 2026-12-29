// The self-test: each role is one running copy of the app, and the roles wait for each other through files in a
// shared folder (see main.rs). Every step reports PASS or FAIL; the first FAIL ends the role with exit code 1.
// What each step stands for is in examples/tauri-app/README.md.

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const put = (key, value = "1") => invoke("example_put", { key, value });
const get = (key) => invoke("example_get", { key });
const report = (line) => invoke("example_report", { line });
const show = (value) => (typeof value === "string" ? value : JSON.stringify(value));

function assert(condition, what) {
  if (!condition) throw new Error("not so: " + what);
}

async function until(check, ms, what) {
  const end = Date.now() + ms;
  for (;;) {
    const found = await check();
    if (found) return found;
    if (Date.now() > end) throw new Error("timed out waiting for " + what);
    await sleep(100);
  }
}

const waitKey = (key, ms = 120000) => until(() => get(key), ms, "the file " + key);

// The next event that nobody took yet and that matches.
function take(match, ms, what) {
  return until(() => {
    const index = inbox.events.findIndex((event, i) => !inbox.used.has(i) && match(event));
    if (index < 0) return null;
    inbox.used.add(index);
    return inbox.events[index];
  }, ms, what);
}

// The next message that matches, whichever event brought it.
function takeMessage(match, ms, what) {
  return until(() => {
    for (const [i, event] of inbox.events.entries()) {
      if (event.type !== "messages") continue;
      for (const [j, message] of event.messages.entries()) {
        const key = `${i}:${j}`;
        if (!inbox.used.has(key) && match(message)) {
          inbox.used.add(key);
          return message;
        }
      }
    }
    return null;
  }, ms, what);
}

async function step(name, body) {
  try {
    const result = await body();
    await report(`PASS ${name}` + (result === undefined ? "" : " -> " + show(result)));
  } catch (e) {
    const why = e instanceof Error ? e.message : show(e);
    await report(`FAIL ${name}: ${why}`);
    await invoke("example_exit", { code: 1 });
    throw e;
  }
}

// Tauri's own refusal of a command the window has no permission for: a plain string. The plugin's failures
// are objects with a `code`.
async function refusedByTauri(promise) {
  try {
    await promise;
  } catch (e) {
    assert(typeof e === "string" && /not allowed/.test(e), "Tauri refuses the command: " + show(e));
    return "refused";
  }
  throw new Error("the command ran: the window should not be allowed it");
}

async function refusedByPlugin(promise) {
  try {
    await promise;
  } catch (e) {
    assert(e && typeof e === "object" && e.code, "the plugin refuses with a code: " + show(e));
    return e.code;
  }
  throw new Error("the command ran");
}

async function connect(name, recoveryKey) {
  return sigilo("connect", { token: await login(name), onEvent: openChannel(), recoveryKey });
}

async function runSelfTest(config) {
  const role = config.selftest;
  const roles = { ana, bruno, bruno2, bruno3 };
  try {
    await report(`START ${role}`);
    await roles[role](config);
    await report(`DONE ${role}`);
    await invoke("example_exit", { code: 0 });
  } catch (e) {
    await report(`ERROR ${role}: ${e instanceof Error ? e.message : show(e)}`);
    await invoke("example_exit", { code: 1 });
  }
}

// ---------------------------------------------------------------------------------------------- Ana

async function ana(config) {
  const phase = (await get("ana-phase")) ?? "start";
  let group = await get("group");
  if (phase === "start") {
    await step("a1 connect gives ready (extra arguments naming other services change nothing: g1)", async () => {
      const status = await sigilo("connect", {
        token: await login(config.name),
        onEvent: openChannel(),
        deliveryUrl: "ws://127.0.0.1:1/v0/ws",
        directoryUrl: "http://127.0.0.1:1",
        key: "00".repeat(32),
      });
      assert(status.state === "ready" && status.userId && status.deviceId, "ready: " + show(status));
      await put("ana-userid", status.userId);
      return status.state;
    });
    await step("a2 the channel hears online", () => take((e) => e.type === "online", 20000, "online").then(() => "online"));
    await step("c1 approve_device is refused to the ordinary window", () =>
      refusedByTauri(sigilo("approve_device", { request: "00" })));
    await step("c2 trust_new_identity is refused to the ordinary window", () =>
      refusedByTauri(sigilo("trust_new_identity", { userId: "00".repeat(16) })));
    await step("c4 create_recovery_key is refused to the ordinary window", () =>
      refusedByTauri(sigilo("create_recovery_key")));
    await step("c5 revoke_device is refused to the ordinary window", () =>
      refusedByTauri(sigilo("revoke_device", { deviceId: "00".repeat(16) })));
    await step("c6 change_recovery_key, use_recovery_key and send_identity_key are refused to the ordinary window", async () => {
      await refusedByTauri(sigilo("send_identity_key", { deviceId: "00".repeat(16) }));
      await refusedByTauri(sigilo("change_recovery_key"));
      await refusedByTauri(sigilo("use_recovery_key", { key: "00".repeat(32) }));
    });
    await step("c7 accept_join_request is refused to the ordinary window", () =>
      refusedByTauri(sigilo("accept_join_request", { group: "00", deviceId: "00".repeat(16) })));
    await step("g2 the webview has no way to read the key or change the services", async () => {
      for (const command of ["get_key", "get_config", "set_config", "set_delivery_url"]) {
        try {
          await sigilo(command);
        } catch (e) {
          assert(typeof e === "string", `${command}: ${show(e)}`);
          continue;
        }
        throw new Error(command + " exists");
      }
    });
    await step("b0 a new user has no groups", async () => {
      assert((await sigilo("groups")).length === 0, "no groups");
    });
    let brunoId;
    await step("b1 lookup finds the other user once he is registered", async () => {
      brunoId = await until(() => sigilo("lookup", { subject: config.partner }).catch(() => null), 90000, "the lookup");
      return brunoId;
    });
    let id;
    await step("b2 create_group, add_user, and Bruno gets a message", async () => {
      const made = await sigilo("create_group");
      await put("group", made);
      await sigilo("add_user", { group: made, userId: brunoId });
      id = await sigilo("send", { group: made, message: { text: "hola" } });
      await put("hola-id", id);
      return id;
    });
    group = await get("group");
    await step("b3 Bruno's reply and reaction arrive as events", async () => {
      await takeMessage((m) => m.text === "buenas" && m.inReplyTo === id && m.sender === brunoId, 60000, "the reply");
      const reaction = await takeMessage((m) => m.inReplyTo === id && m.text === "👍", 60000, "the reaction");
      return "disposition " + reaction.disposition;
    });
    await step("b4 an edit and a delete", async () => {
      await sigilo("send", { group, message: { text: "hola (editado)", replaces: id } });
      await waitKey("edit-ok");
      await sigilo("send", { group, message: { replaces: id } });
      await waitKey("delete-ok");
    });
    await step("e1 the connection is cut: offline", async () => {
      await put("cut-ready");
      await take((e) => e.type === "offline", 120000, "offline");
      await put("offline-ana");
    });
    await step("e2 a message while offline is refused with a code", async () => {
      return refusedByPlugin(sigilo("send", { group, message: { text: "no sale" } }));
    });
    await step("e3 the connection comes back: online, and what is said now arrives", async () => {
      await take((e) => e.type === "online", 180000, "online again");
      await sigilo("send", { group, message: { text: "tras el corte" } });
      await waitKey("after-cut-ok");
    });
    await put("ana-phase", "restarted");
    await report("RESTART the application");
    await invoke("example_restart");
    await sleep(60000);
  } else if (phase === "restarted") {
    await step("f1 after a restart, the same user and the history are there", async () => {
      const status = await connect(config.name);
      assert(status.state === "ready" && status.userId === (await get("ana-userid")), "same user: " + show(status));
      const history = await sigilo("history", { group });
      const texts = history.map((m) => m.text);
      assert(texts.includes("tras el corte") && texts.includes("buenas"), "history: " + show(texts));
      return texts.length + " messages";
    });
    await step("d0 the second computer joins", async () => {
      await put("start-bruno2");
      await waitKey("bruno2-ready", 240000);
      await sigilo("send", { group, message: { text: "para los dos equipos" } });
      await waitKey("bruno2-saw");
    });
    await put("ana-phase", "reloaded");
    await report("RELOAD the window");
    location.reload();
    await sleep(60000);
  } else if (phase === "reloaded") {
    await step("f2 after a reload the session still answers, but its old channel is gone", async () => {
      const groups = await sigilo("groups");
      assert(groups.length === 1 && groups[0].id === group, "the group: " + show(groups));
    });
    await step("f3 connect again with a new channel: no second session, messages arrive once", async () => {
      const status = await connect(config.name);
      assert(status.state === "ready", show(status));
      await take((e) => e.type === "online", 30000, "online");
      await put("ana-reloaded");
      await takeMessage((m) => m.text === "para la ventana nueva", 60000, "the message for the new window");
      await sleep(5000);
      const copies = inbox.events.flatMap((e) => (e.type === "messages" ? e.messages : []))
        .filter((m) => m.text === "para la ventana nueva").length;
      assert(copies === 1, "copies of the message: " + copies);
    });
    await put("ana-finished");
  }
}

// -------------------------------------------------------------------------------------------- Bruno

async function bruno(config) {
  await step("a1 connect gives ready", async () => {
    const status = await connect(config.name);
    assert(status.state === "ready", show(status));
    return status.state;
  });
  await step("a2 the channel hears online", () => take((e) => e.type === "online", 20000, "online").then(() => "online"));
  await put("bruno-ready");
  await step("h1 the trusted window makes the recovery key, once", async () => {
    const key = await sigilo("create_recovery_key");
    assert(/^[0-9a-f]{64}$/.test(key), "a key of 64 hexadecimal digits");
    await put("recovery-key", key);
    assert((await refusedByPlugin(sigilo("create_recovery_key"))) === "refused", "a second key is refused");
  });
  // The second computer asks to be approved whenever it starts: this window is allowed to.
  const approval = (async () => {
    const request = await waitKey("bruno2-request", 600000);
    await sigilo("approve_device", { request });
    await put("bruno2-approved");
  })();
  // The second computer asks for the identity key once it is up: this window is allowed to give it.
  const identityAnswer = (async () => {
    const asked = await take((e) => e.type === "identityRequested", 600000, "identityRequested");
    await sigilo("send_identity_key", { deviceId: asked.deviceId });
    await waitKey("bruno2-identity", 240000);
    return asked.deviceId;
  })();
  await step("c3 trust_new_identity reaches the plugin in the trusted window", async () => {
    // It names nobody, so the plugin answers (a code) or does nothing: what matters is that Tauri allows it.
    try {
      await sigilo("trust_new_identity", { userId: "00".repeat(16) });
    } catch (e) {
      assert(e && typeof e === "object" && e.code, "the plugin answers: " + show(e));
    }
  });
  const group = await waitKey("group", 120000);
  await step("b1 joined, and the first message arrives", async () => {
    await take((e) => e.type === "joined" && e.group === group, 90000, "joined");
    const first = await takeMessage((m) => m.text === "hola", 60000, "hola");
    await put("ana-id", first.sender);
    await sigilo("send", { group, message: { text: "buenas", inReplyTo: first.id } });
    await sigilo("send", { group, message: { text: "👍", disposition: 2, inReplyTo: first.id } });
    return first.id;
  });
  const anaId = await get("ana-id");
  const id = await get("hola-id");
  await step("b2 the edit and the delete name the message and come from its sender", async () => {
    const edit = await takeMessage((m) => m.replaces === id && m.text === "hola (editado)", 60000, "the edit");
    assert(edit.sender === anaId, "the edit comes from the sender of the message");
    await put("edit-ok");
    const deletion = await takeMessage((m) => m.replaces === id && (m.text ?? null) === null, 60000, "the delete");
    assert(deletion.sender === anaId, "the delete comes from the sender of the message");
    await put("delete-ok");
  });
  await step("e1 the connection is cut and comes back", async () => {
    await take((e) => e.type === "offline", 120000, "offline");
    await put("offline-bruno");
    await take((e) => e.type === "online", 180000, "online again");
    await takeMessage((m) => m.text === "tras el corte", 60000, "the message after the cut");
    await put("after-cut-ok");
  });
  await step("d1 approve_device in the trusted window approves the second computer", () => approval);
  await step("g3 a message to the new window of Ana", async () => {
    await waitKey("ana-reloaded", 300000);
    await sigilo("send", { group, message: { text: "para la ventana nueva" } });
  });
  await waitKey("ana-finished", 120000);
  // From here to k4 this window is a second user, Carla: she makes a group of her own, so she is its only admin and
  // the only one who may let a computer in. While she is signed in Bruno's session is closed, so nothing writes to
  // his backup and the group's new key can't reach it.
  // shortcut: the trusted window plays Carla; a fifth process only if two windows of two users must be on at once.
  await identityAnswer; // its requests live in the session that is about to be replaced
  const carla = config.name.replace(/^bruno-/, "carla-");
  let group2, brunoId;
  await step("k1 another user makes a group with Bruno's computers in it, and Bruno's backup takes it", async () => {
    assert((await connect(carla)).state === "ready", "Carla is ready");
    brunoId = await sigilo("lookup", { subject: config.name });
    group2 = await sigilo("create_group");
    await sigilo("add_user", { group: group2, userId: brunoId });
    await put("group2", group2);
    assert((await connect(config.name)).state === "ready", "Bruno is ready"); // joins and writes the backup
    await take((e) => e.type === "joined" && e.group === group2, 30000, "joined");
    assert((await sigilo("groups")).some((g) => g.id === group2 && g.active), "Bruno is in the group");
    // shortcut: nothing says the backup was written; two upkeeps pass (a failed write is tried again), and when
    // there is an event for it, use it.
    await sleep(5000);
  });
  await step("k2 Carla takes Ana out: the group moves on to a new key and Bruno's backup keeps the old one", async () => {
    assert((await connect(carla)).state === "ready", "Carla is ready"); // closes Bruno's session
    await sigilo("add_user", { group: group2, userId: anaId });
    await sigilo("remove_user", { group: group2, userId: anaId });
    await put("group2-moved");
  });
  await step("k3 the computer that came back asks on its own: this window is told once and lets it in", async () => {
    const device = await waitKey("bruno3-device", 300000);
    const asked = await take((e) => e.type === "joinRequested" && e.group === group2, 180000, "joinRequested");
    assert(asked.userId === brunoId && asked.deviceId === device && asked.replaces.length === 0, "who asks: " + show(asked));
    await sleep(5000);
    const told = inbox.events.filter((e) => e.type === "joinRequested" && e.group === group2).length;
    assert(told === 1, "told " + told + " times");
    assert((await refusedByPlugin(sigilo("accept_join_request", { group: group2, deviceId: "09".repeat(16) }))) === "refused", "an unknown request is refused");
    await sigilo("accept_join_request", { group: group2, deviceId: device });
    assert((await refusedByPlugin(sigilo("accept_join_request", { group: group2, deviceId: device }))) === "refused", "answered: it is gone");
    await sigilo("send", { group: group2, message: { text: "bienvenido" } });
    await takeMessage((m) => m.text === "gracias", 120000, "the answer of the new computer");
  });
  await step("k4 Bruno's window is back and catches up through the key it missed", async () => {
    assert((await connect(config.name)).state === "ready", "Bruno is ready");
    await takeMessage((m) => m.text === "gracias", 120000, "what was said in the group while Bruno's window was closed");
  });
  await step("h3 what the computer that came back from the backup says arrives", async () => {
    await takeMessage((m) => m.text === "de vuelta", 120000, "the message of the restored computer");
    await waitKey("bruno3-done");
  });
  await step("i1 send_identity_key in the trusted window gives the second computer the identity key", async () => {
    assert((await identityAnswer) === (await get("bruno2-device")), "it was the second computer that asked");
  });
  await step("h4 devices lists the three computers, and revoke_device takes the second one out", async () => {
    const second = await get("bruno2-device");
    const before = await sigilo("devices");
    assert(before.length === 3 && before.filter((d) => d.current).length === 1, "three devices: " + show(before));
    assert(before.some((d) => d.deviceId === second), "the second computer is listed");
    await refusedByPlugin(sigilo("revoke_device", { deviceId: before.find((d) => d.current).deviceId }));
    await sigilo("revoke_device", { deviceId: second });
    const after = await sigilo("devices");
    assert(after.length === 2 && !after.some((d) => d.deviceId === second), "the second computer is gone: " + show(after));
  });
  await step("h5 change_recovery_key gives a new key, and the old one opens nothing", async () => {
    const old = await get("recovery-key");
    const changed = await sigilo("change_recovery_key");
    assert(/^[0-9a-f]{64}$/.test(changed.key) && changed.key !== old, "a new key: " + show(changed));
    assert(changed.oldBackupDeleted === true, "the old backup is gone: " + show(changed));
    assert((await refusedByPlugin(sigilo("use_recovery_key", { key: old }))) === "recoveryKey", "the old key opens nothing");
  });
}

// ------------------------------------------------------------------------------------------- Bruno 2

// The same user as Bruno on another computer: another folder of data, the same login.
async function bruno2(config) {
  await waitKey("start-bruno2", 600000);
  let status;
  await step("d2 connect on the second computer asks to be approved", async () => {
    status = await connect(config.name);
    assert(status.state === "needsApproval" && status.request, "needs approval: " + show(status));
    await put("bruno2-request", status.request);
    return status.state;
  });
  await step("d3 once approved, connect gives ready and the group arrives", async () => {
    await waitKey("bruno2-approved", 240000);
    status = await until(async () => {
      const now = await connect(config.name).catch(() => null);
      return now && now.state === "ready" ? now : null;
    }, 120000, "ready");
    await until(async () => (await sigilo("groups")).some((g) => g.active), 180000, "the group");
    await put("bruno2-device", status.deviceId);
    await put("bruno2-ready");
  });
  await step("d4 what is said afterwards arrives on the second computer", async () => {
    await takeMessage((m) => m.text === "para los dos equipos", 120000, "the message");
    await put("bruno2-saw");
  });
  await step("i2 request_identity_key brings the identity key from the trusted window", async () => {
    await sigilo("request_identity_key");
    await take((e) => e.type === "identityKeyReceived", 180000, "identityKeyReceived");
    assert((await refusedByPlugin(sigilo("request_identity_key"))) === "refused", "it holds the key now");
    await put("bruno2-identity");
  });
}

// ------------------------------------------------------------------------------------------- Bruno 3

// Bruno loses every computer he had and comes back on a new one with the recovery key alone.
async function bruno3(config) {
  await waitKey("ana-finished", 600000);
  const recoveryKey = await waitKey("recovery-key");
  const group2 = await waitKey("group2");
  await waitKey("group2-moved", 600000); // the group's key has moved on since the backup was last written
  await step("h2 a new computer comes back from the backup with the recovery key", async () => {
    const status = await connect(config.name, recoveryKey);
    assert(status.state === "ready", "ready: " + show(status));
    assert(status.restored && status.restored.groups === 1 && status.restored.skipped === 1, "restored: " + show(status));
    const group = await get("group");
    const groups = await sigilo("groups");
    assert(groups.some((g) => g.id === group && g.active), "the group is back: " + show(groups));
    assert(!groups.some((g) => g.id === group2), "the group the backup can't bring back isn't there yet: " + show(groups));
    await sigilo("send", { group, message: { text: "de vuelta" } });
    await put("bruno3-device", status.deviceId);
    return show(status.restored);
  });
  await step("k5 the computer asks for the group it was left out of on its own, is let in, and what is said there arrives", async () => {
    await take((e) => e.type === "joined" && e.group === group2, 180000, "joined");
    await takeMessage((m) => m.text === "bienvenido", 60000, "the welcome");
    await sigilo("send", { group: group2, message: { text: "gracias" } });
    await put("bruno3-done"); // h3 of the trusted window waits for it
  });
}
