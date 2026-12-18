// Opens a page in headless Chromium over the DevTools protocol and prints the text of its #out
// element once it starts with DONE. Usage: node run.mjs <chrome> <page.html> <profile dir>
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';

const [chrome, page, profile] = process.argv.slice(2);
rmSync(profile, { recursive: true, force: true });
mkdirSync(profile, { recursive: true });
// Chromium's singleton socket lives in TMPDIR, whose path must stay short.
const sockets = mkdtempSync((tmpdir().length > 40 ? '/tmp' : tmpdir()) + '/wc');
const proc = spawn(chrome, ['--headless=new', '--no-sandbox', '--disable-gpu', '--remote-debugging-port=0',
  '--user-data-dir=' + profile, 'file://' + page], { stdio: 'ignore', env: { ...process.env, TMPDIR: sockets } });
const sleep = ms => new Promise(r => setTimeout(r, ms));
try {
  let port;
  for (let i = 0; i < 200 && !port; i++) {
    await sleep(100);
    if (existsSync(profile + '/DevToolsActivePort')) {
      port = readFileSync(profile + '/DevToolsActivePort', 'utf8').split('\n')[0];
    }
  }
  if (!port) throw new Error('Chromium did not start');
  const targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
  const ws = new WebSocket(targets.find(t => t.type === 'page').webSocketDebuggerUrl);
  await new Promise(r => ws.addEventListener('open', r));
  let id = 0;
  const pending = new Map();
  ws.addEventListener('message', m => {
    const d = JSON.parse(m.data);
    pending.get(d.id)?.(d);
    pending.delete(d.id);
  });
  const evaluate = expression => new Promise(r => {
    pending.set(++id, r);
    ws.send(JSON.stringify({ id, method: 'Runtime.evaluate', params: { expression } }));
  });
  let text = '';
  for (let i = 0; i < 600 && !text.startsWith('DONE'); i++) {
    await sleep(100);
    const r = await evaluate("document.getElementById('out')?.textContent ?? ''");
    text = r.result?.result?.value ?? '';
  }
  console.log(text);
  ws.close();
} finally {
  proc.kill();
  rmSync(sockets, { recursive: true, force: true });
}
