// What the manual screen and the self-test share. No framework: the page is plain JavaScript.
const { invoke, Channel } = window.__TAURI__.core;

const sigilo = (command, args) => invoke("plugin:sigilo|" + command, args);
const hexOf = (id) => id; // IDs already come as hex strings

// Everything that comes through the channel, kept, so that a step can look for what already arrived.
const inbox = { events: [], used: new Set() };

function openChannel() {
  const channel = new Channel();
  channel.onmessage = (event) => inbox.events.push(event);
  return channel;
}

async function login(name) {
  const { login } = await invoke("example_config");
  const response = await fetch(`${login}/token?sub=${encodeURIComponent(name)}`);
  if (!response.ok) throw new Error("the login answered " + response.status);
  return response.text();
}
