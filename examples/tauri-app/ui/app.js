// The screen for trying it by hand. The self-test (selftest.js) runs instead when a role is set.
(async () => {
  const config = await invoke("example_config");
  if (config.selftest) return runSelfTest(config);
  const $ = (id) => document.getElementById(id);
  const show = (line) => { $("log").textContent += line + "\n"; $("log").scrollTop = 1e9; };
  $("who").textContent = config.name;

  const channel = new Channel();
  channel.onmessage = (event) => {
    if (event.type === "messages") {
      for (const m of event.messages) show(`${m.sender.slice(0, 6)}: ${m.text ?? "(" + m.kind + ")"}`);
    } else {
      show(JSON.stringify(event));
    }
  };

  async function refreshGroups() {
    const groups = await sigilo("groups");
    $("group").replaceChildren(...groups.map((g) => Object.assign(new Option(g.id.slice(0, 8) + (g.active ? "" : " (out)"), g.id))));
  }

  $("connect").onclick = async () => {
    try {
      const status = await sigilo("connect", { token: await login(config.name), onEvent: channel });
      $("status").textContent = JSON.stringify(status);
      if (status.state === "ready") await refreshGroups();
    } catch (e) { show("connect failed: " + JSON.stringify(e)); }
  };
  $("new-group").onclick = async () => { try { await sigilo("create_group"); await refreshGroups(); } catch (e) { show(JSON.stringify(e)); } };
  $("add").onclick = async () => {
    try {
      const userId = await sigilo("lookup", { subject: $("subject").value });
      await sigilo("add_user", { group: $("group").value, userId });
    } catch (e) { show(JSON.stringify(e)); }
  };
  $("send").onclick = async () => {
    try { await sigilo("send", { group: $("group").value, message: { text: $("text").value } }); $("text").value = ""; }
    catch (e) { show(JSON.stringify(e)); }
  };
})();
