#!/usr/bin/env node
// Fake log generator: appends realistic-looking lines to a file, like a running app would.
//
//   node generator.js <file> [--every ms] [--count N]
//
// Default: one line every 1000 ms, forever (Ctrl+C to stop).
// Run `node shipper.js ship <file> <source> --follow` in another terminal to ship them live.
const fs = require('node:fs');

const arg = (name, def) => {
  const i = process.argv.indexOf(name);
  return i === -1 ? def : Number(process.argv[i + 1]);
};
const file = process.argv[2];
if (!file || file.startsWith('--')) {
  console.log('usage: node generator.js <file> [--every ms] [--count N]');
  process.exit(1);
}
const every = arg('--every', 1000);
const count = arg('--count', Infinity);

const pick = (a) => a[Math.floor(Math.random() * a.length)];
const int = (lo, hi) => lo + Math.floor(Math.random() * (hi - lo + 1));
const ip = () => `${pick(['10.0.1', '10.0.2', '192.168.5', '203.0.113'])}.${int(2, 250)}`;
const users = ['alice', 'bob', 'carol', 'dave', 'admin', 'deploy', 'guest'];
const paths = ['/', '/login', '/api/orders', '/api/users/42', '/static/app.js', '/health', '/admin'];

// Each template returns [level, message]. Weights make normal traffic common and errors rare.
const events = [
  [40, () => {
    const status = pick([200, 200, 200, 200, 201, 304, 404, 500]);
    return [status >= 500 ? 'ERROR' : status >= 400 ? 'WARN' : 'INFO',
      `http ${pick(['GET', 'GET', 'POST', 'PUT', 'DELETE'])} ${pick(paths)} status=${status} ip=${ip()} ms=${int(2, 900)}`];
  }],
  [15, () => ['INFO', `auth login ok user=${pick(users)} ip=${ip()}`]],
  [8, () => ['WARN', `auth login failed user=${pick(users)} ip=${ip()} reason=${pick(['bad_password', 'unknown_user', 'mfa_timeout'])}`]],
  [10, () => ['INFO', `app job ${pick(['backup', 'report', 'cleanup', 'sync'])} finished in ${int(1, 120)}s`]],
  [5, () => ['WARN', `app disk /var usage=${int(80, 97)}%`]],
  [4, () => ['ERROR', `app db query timeout after ${int(5, 30)}s table=${pick(['orders', 'users', 'sessions'])}`]],
  [3, () => ['INFO', `auth sudo user=${pick(['admin', 'deploy'])} cmd="${pick(['systemctl restart nginx', 'apt upgrade', 'cat /etc/shadow'])}"`]],
  [2, () => ['CRITICAL', `app service ${pick(['api', 'worker', 'scheduler'])} crashed exit=${pick([1, 137, 139])}`]],
];
const total = events.reduce((s, [w]) => s + w, 0);
function nextLine() {
  let r = Math.random() * total;
  for (const [w, make] of events) {
    if ((r -= w) < 0) {
      const [level, msg] = make();
      return `${new Date().toISOString()} ${level} ${msg}`;
    }
  }
}

let n = 0;
const timer = setInterval(() => {
  const line = nextLine();
  fs.appendFileSync(file, line + '\n');   // whole line + newline in one write, so the shipper never reads half a line
  console.log(line);
  if (++n >= count) clearInterval(timer);
}, every);
