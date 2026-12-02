#!/usr/bin/env node
// Log producer: plays a small company's systems and writes their logs, each in its own
// real-world format, the way the real services would.
//
//   node producer.js [--dir logs] [--rate 2] [--scenario normal|bruteforce|outage|insider]
//                    [--at 10] [--count N]
//
//   logs/web.log    nginx access log        logs/auth.log   sshd / sudo (syslog)
//   logs/app.log    application, JSON lines logs/db.log     PostgreSQL
//
// --rate      events per second (one event writes 1-3 related lines across the files)
// --scenario  an incident that starts --at seconds after launch, on top of normal traffic:
//               bruteforce  SSH password guessing that ends in a root login
//               outage      database runs out of connections, the site returns 5xx
//               insider     a DB admin changes a balance, then wipes the audit trail
//             Incident lines are marked "!!" on screen: those are the lines an attacker
//             would later edit or delete - use them for the tamper test.
// --count     stop after N events (default: run until Ctrl+C)
const fs = require('node:fs');
const path = require('node:path');

const opt = (name, def) => {
  const i = process.argv.indexOf('--' + name);
  return i === -1 ? def : process.argv[i + 1];
};
const DIR = path.resolve(opt('dir', 'logs'));
const RATE = Number(opt('rate', 2));
const SCENARIO = opt('scenario', 'normal');
const AT = Number(opt('at', 10)) * 1000;
const COUNT = Number(opt('count', Infinity));
if (!['normal', 'bruteforce', 'outage', 'insider'].includes(SCENARIO)) {
  console.log('scenario must be normal, bruteforce, outage or insider');
  process.exit(1);
}
fs.mkdirSync(DIR, { recursive: true });

// ---------------------------------------------------------------- helpers
const pick = (a) => a[Math.floor(Math.random() * a.length)];
const int = (lo, hi) => lo + Math.floor(Math.random() * (hi - lo + 1));
const pad = (n, w = 2) => String(n).padStart(w, '0');
const HOST = 'app-01';
const users = ['alice', 'bob', 'carol', 'dave', 'erin', 'frank'];
const staffIp = () => `10.30.${int(1, 9)}.${int(2, 250)}`;
const pages = ['/', '/dashboard', '/api/v1/orders', '/api/v1/accounts/me', '/api/v1/reports/daily', '/static/app.js'];
const agents = ['Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5)', 'okhttp/4.12.0'];
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function stamps() {
  const d = new Date();
  const off = -d.getTimezoneOffset();
  const tz = (off < 0 ? '-' : '+') + pad(Math.floor(Math.abs(off) / 60)) + pad(Math.abs(off) % 60);
  const date = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  const ms = pad(d.getMilliseconds(), 3);
  return {
    iso: d.toISOString(),
    syslog: `${date}T${time}.${ms}${tz.slice(0, 3)}:${tz.slice(3)}`,
    nginx: `${pad(d.getDate())}/${MON[d.getMonth()]}/${d.getFullYear()}:${time} ${tz}`,
    pg: `${date} ${time}.${ms} ${tz.slice(0, 3)}`,
  };
}

// one writer per file; a whole line + "\n" per write, so a shipper never reads half a line
const out = (file, line, incident) => {
  fs.appendFileSync(path.join(DIR, file), line + '\n');
  console.log(`${incident ? '!!' : '  '} ${file.padEnd(8)} ${line}`);
};
const web = (ip, user, method, url, status, mark) =>
  out('web.log', `${ip} - ${user || '-'} [${stamps().nginx}] "${method} ${url} HTTP/1.1" ${status} ${int(90, 4800)} "-" "${pick(agents)}" rt=${(Math.random() * (status >= 500 ? 30 : 0.9)).toFixed(3)}`, mark);
const auth = (proc, msg, mark) => out('auth.log', `${stamps().syslog} ${HOST} ${proc}: ${msg}`, mark);
const app = (level, event, fields, mark) => out('app.log', JSON.stringify({ ts: stamps().iso, level, service: 'orders-api', event, ...fields }), mark);
const db = (level, msg, who = 'orders@shop', mark) => out('db.log', `${stamps().pg} [${int(2000, 9999)}] ${who} ${level}:  ${msg}`, mark);

// ---------------------------------------------------------------- normal traffic
// Each event is one thing that happened; it leaves traces in every system it touched.
const normal = [
  [30, () => { const u = pick(users); web(staffIp(), u, 'GET', pick(pages), pick([200, 200, 200, 304])); }],
  [14, () => {
    const u = pick(users), ip = staffIp();
    web(ip, u, 'POST', '/api/v1/auth/login', 200);
    app('INFO', 'login_success', { user: u, ip, mfa: true });
  }],
  [12, () => {
    const u = pick(users), id = `ORD-${int(100000, 999999)}`, amount = int(5, 900) * 1000;
    web(staffIp(), u, 'POST', '/api/v1/orders', 201);
    db('LOG', `duration: ${(Math.random() * 20).toFixed(3)} ms  statement: INSERT INTO orders (id, customer, amount) VALUES ('${id}', '${u}', ${amount})`);
    app('INFO', 'order_created', { user: u, order: id, amount, currency: 'MNT' });
  }],
  [10, () => db('LOG', `duration: ${(Math.random() * 40).toFixed(3)} ms  statement: SELECT * FROM orders WHERE customer = '${pick(users)}' ORDER BY created_at DESC LIMIT 20`)],
  [6, () => {
    const u = pick(users), ip = staffIp();
    web(ip, null, 'POST', '/api/v1/auth/login', 401);
    app('WARN', 'login_failed', { user: u, ip, reason: pick(['bad_password', 'mfa_timeout']) });
  }],
  [5, () => { const u = pick(['deploy', 'opsadmin']); auth(`sshd[${int(1000, 9999)}]`, `Accepted publickey for ${u} from ${staffIp()} port ${int(40000, 60000)} ssh2: ED25519 SHA256:${Buffer.from(String(Math.random())).toString('base64').slice(0, 27)}`); }],
  [4, () => { auth(`CRON[${int(1000, 9999)}]`, 'pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)'); app('INFO', 'job_finished', { job: pick(['backup', 'daily-report', 'cleanup']), seconds: int(1, 90) }); }],
  [3, () => { const ms = int(1200, 9000); db('LOG', `duration: ${ms}.000 ms  statement: SELECT customer, sum(amount) FROM orders GROUP BY customer`); app('WARN', 'slow_query', { ms, table: 'orders' }); }],
  [2, () => web(`203.0.113.${int(2, 250)}`, null, 'GET', pick(['/.env', '/wp-login.php', '/admin']), 404)],
];
const total = normal.reduce((s, [w]) => s + w, 0);
function normalEvent() {
  let r = Math.random() * total;
  for (const [w, run] of normal) if ((r -= w) < 0) return run();
}

// ---------------------------------------------------------------- incidents
// A list of steps; one step is played per tick, so the incident is spread through normal traffic.
const M = true; // marks an incident line
const incidents = {
  bruteforce: () => {
    const ip = '203.0.113.66', steps = [];
    for (let i = 0; i < 20; i++) steps.push(() => auth(`sshd[${int(1000, 9999)}]`, `Failed password for ${pick(['root', 'root', 'admin', 'oracle'])} from ${ip} port ${int(40000, 60000)} ssh2`, M));
    steps.push(() => auth(`sshd[${int(1000, 9999)}]`, `Accepted password for root from ${ip} port ${int(40000, 60000)} ssh2`, M));
    steps.push(() => auth('sudo', '    root : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow', M));
    steps.push(() => auth('sudo', '    root : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND=/usr/sbin/useradd -m -G sudo support2', M));
    steps.push(() => app('CRITICAL', 'security_alert', { rule: 'ssh_bruteforce_then_login', ip, failed: 20 }, M));
    return steps;
  },
  outage: () => {
    const steps = [];
    steps.push(() => db('LOG', 'checkpoints are occurring too frequently (4 seconds apart)', 'postgres@postgres', M));
    for (let i = 0; i < 4; i++) steps.push(() => { db('FATAL', 'remaining connection slots are reserved for non-replication superuser connections', 'orders@shop', M); app('ERROR', 'db_timeout', { seconds: int(5, 30), pool: 'exhausted' }, M); });
    for (let i = 0; i < 8; i++) steps.push(() => web(staffIp(), pick(users), pick(['GET', 'POST']), '/api/v1/orders', pick([500, 502, 503]), M));
    steps.push(() => app('CRITICAL', 'service_crashed', { exit: 137, reason: 'OOMKilled' }, M));
    steps.push(() => auth('systemd[1]', 'orders-api.service: Main process exited, code=killed, status=9/KILL', M));
    steps.push(() => auth('sudo', ' opsadmin : TTY=pts/0 ; PWD=/home/opsadmin ; USER=root ; COMMAND=/usr/bin/systemctl restart orders-api postgresql', M));
    steps.push(() => db('LOG', 'database system is ready to accept connections', 'postgres@postgres', M));
    steps.push(() => app('INFO', 'service_started', { version: '4.12.3' }, M));
    return steps;
  },
  insider: () => {
    const ip = '10.30.9.77', acct = 'MN12-0005-0001-2345-6789';
    return [
      () => auth(`sshd[${int(1000, 9999)}]`, `Accepted publickey for dbadmin from ${ip} port ${int(40000, 60000)} ssh2: ED25519 SHA256:q3Vb4N2pZ0yGkT7XwE1sA9fR6hJ8mU5`, M),
      () => auth('sudo', '  dbadmin : TTY=pts/2 ; PWD=/home/dbadmin ; USER=postgres ; COMMAND=/usr/bin/psql shop', M),
      () => db('LOG', `statement: SELECT id, owner, balance FROM accounts WHERE id = '${acct}'`, 'postgres@shop', M),
      () => db('LOG', `statement: UPDATE accounts SET balance = balance + 5000000 WHERE id = '${acct}'`, 'postgres@shop', M),
      () => db('LOG', "statement: DELETE FROM audit_log WHERE actor = 'dbadmin' AND created_at > now() - interval '1 hour'", 'postgres@shop', M),
      () => auth('sudo', '  dbadmin : TTY=pts/2 ; PWD=/home/dbadmin ; USER=root ; COMMAND=/usr/bin/truncate -s 0 /var/log/postgresql/postgresql.log', M),
      () => app('WARN', 'balance_changed_outside_app', { account: acct, delta: 5000000, currency: 'MNT' }, M),
      () => auth(`sshd[${int(1000, 9999)}]`, `Disconnected from user dbadmin ${ip} port ${int(40000, 60000)}`, M),
    ];
  },
};

// ---------------------------------------------------------------- main loop
const started = Date.now();
let script = null, n = 0;
console.log(`producing into ${DIR}  (${RATE} events/s, scenario: ${SCENARIO}${SCENARIO !== 'normal' ? `, starts after ${AT / 1000}s` : ''})`);
const timer = setInterval(() => {
  if (SCENARIO !== 'normal' && script === null && Date.now() - started >= AT) {
    script = incidents[SCENARIO]();
    console.log(`\n>>> incident "${SCENARIO}" starts: ${script.length} steps, lines marked !!\n`);
  }
  // while an incident runs, every second tick is an incident step; normal traffic continues around it
  if (script && script.length && n % 2 === 0) script.shift()();
  else normalEvent();
  if (script && !script.length) { console.log(`\n>>> incident "${SCENARIO}" finished\n`); script = undefined; }
  if (++n >= COUNT) clearInterval(timer);
}, 1000 / RATE);
