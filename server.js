// IB X Host v5.0
require('dotenv').config();
const express  = require('express');
const cors     = require('cors');
const path     = require('path');
const fs       = require('fs');
const { spawn }= require('child_process');
const crypto   = require('crypto');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const multer   = require('multer');
const AdmZip   = require('adm-zip');
const mongoose = require('mongoose');

const app          = express();
const PORT         = process.env.PORT || 3000;
const JWT_SECRET   = process.env.JWT_SECRET || 'ibx-change-me';
const MONGO_URI    = process.env.MONGODB_URI || '';
const TMP_DIR      = path.join('/tmp', 'ibx-bots');
const LOGS_DIR     = path.join('/tmp', 'ibx-logs');
const AUTO_INSTALL = path.join(__dirname, 'auto_install.py');

for (const d of [TMP_DIR, LOGS_DIR]) fs.mkdirSync(d, { recursive: true });

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ── Schemas ───────────────────────────────────────────────────────────────────
const userSchema = new mongoose.Schema({
  username:   { type: String, unique: true, lowercase: true },
  password:   String,
  role:       { type: String, enum: ['owner','admin','user'], default: 'user' },
  approved:   { type: Boolean, default: false },
  bot_limit:  { type: Number, default: 2 },
  created_at: { type: Date, default: Date.now }
});

const botSchema = new mongoose.Schema({
  short_id:    { type: String, unique: true },
  user_id:     mongoose.Schema.Types.ObjectId,
  name:        String,
  token:       { type: String, unique: true },
  entry:       String,
  auto_restart:{ type: Boolean, default: true },
  was_running: { type: Boolean, default: false },
  has_code:    { type: Boolean, default: false },
  // FIXED: Map of Buffer causes CastError on save. Use array of subdocs.
  files: [{
    name: { type: String, required: true },
    data: { type: Buffer, required: true }
  }],
  // last logs survive Render sleep / process restart
  saved_logs:  { type: [String], default: [] },
  created_at:  { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);
const Bot  = mongoose.model('Bot',  botSchema);

// ── Process tracking ──────────────────────────────────────────────────────────
const running = new Map();

function getBotDir(id)  { const d = path.join(TMP_DIR, id);   if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true }); return d; }
function getLogFile(id) { return path.join(LOGS_DIR, id + '.log'); }

function addLog(id, line) {
  // skip ultra-noisy empty / whitespace-only lines
  if (!line || !String(line).trim()) return;
  const stamp = `[${new Date().toLocaleTimeString()}] ${line}`;
  const e = running.get(id);
  if (e) {
    e.logs.push(stamp);
    // keep only last 200 lines in memory (was 800 → lag)
    if (e.logs.length > 200) e.logs.splice(0, e.logs.length - 200);
    // Mongo flush every 20s (was 3s → heavy writes)
    if (!e._logFlush) {
      e._logFlush = setTimeout(() => {
        e._logFlush = null;
        persistLogs(id, e.logs).catch(() => {});
      }, 20000);
    }
  }
  // disk log also capped by occasional truncate
  fs.appendFile(getLogFile(id), stamp + '\n', () => {});
}

async function persistLogs(id, logs) {
  const slice = (logs || []).slice(-100);
  await Bot.findOneAndUpdate({ short_id: id }, { saved_logs: slice });
}

async function restoreFiles(bot) {
  const dir = getBotDir(bot.short_id);
  for (const f of fs.readdirSync(dir)) {
    if (['libs','__pycache__'].includes(f)) continue;
    fs.rmSync(path.join(dir, f), { recursive: true, force: true });
  }
  const list = bot.files || [];
  for (const item of list) {
    if (!item || !item.name || !item.data) continue;
    const dest = path.join(dir, item.name);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, item.data);
  }
}

async function saveFiles(bot, dir) {
  const files = [];
  function walk(d, base = d) {
    if (!fs.existsSync(d)) return;
    for (const f of fs.readdirSync(d)) {
      if (['libs','__pycache__','.git'].includes(f)) continue;
      const full = path.join(d, f), rel = path.relative(base, full);
      if (fs.statSync(full).isDirectory()) walk(full, base);
      else files.push({ name: rel, data: fs.readFileSync(full) });
    }
  }
  walk(dir);
  bot.files = files;
  await bot.save();
  return files.map(f => f.name);
}

function walkFiles(bot) {
  return (bot.files || []).map(f => f.name);
}

function detectEntry(files) {
  const pref = ['bot.py','main.py','app.py','run.py','index.py','start.py'];
  for (const p of pref) if (files.includes(p)) return p;
  const shallow = files.filter(f => !f.includes('/') && f.endsWith('.py'));
  return shallow[0] || files.find(f => f.endsWith('.py')) || null;
}

function botView(b, username) {
  return {
    id: b.short_id, name: b.name, username: username || null,
    status: running.has(b.short_id) ? 'running' : (b.was_running ? 'starting' : 'stopped'),
    has_code: !!b.has_code, entry: b.entry, auto_restart: !!b.auto_restart,
    files: walkFiles(b), created_at: b.created_at
  };
}

// ── Auth middleware ───────────────────────────────────────────────────────────
function authMw(req, res, next) {
  const h = req.headers.authorization;
  if (!h?.startsWith('Bearer ')) return res.status(401).json({ error: 'unauthorized' });
  try { req.user = jwt.verify(h.split(' ')[1], JWT_SECRET); next(); }
  catch { return res.status(401).json({ error: 'invalid token' }); }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'forbidden' });
    next();
  };
}

const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 100 * 1024 * 1024 } });

// ── Auth ──────────────────────────────────────────────────────────────────────
app.post('/api/register', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password || username.length < 3 || password.length < 5)
      return res.status(400).json({ error: 'Username min 3, password min 5' });
    const hash = await bcrypt.hash(password, 10);
    await User.create({ username: username.toLowerCase(), password: hash, approved: false });
    res.json({ ok: true, message: 'Account created. Wait for owner approval.' });
  } catch (e) {
    res.status(400).json({ error: e.code === 11000 ? 'Username taken' : e.message });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = await User.findOne({ username: username?.toLowerCase() });
    if (!user || !(await bcrypt.compare(password, user.password)))
      return res.status(401).json({ error: 'Invalid credentials' });
    if (!user.approved)
      return res.status(403).json({ error: 'Account pending approval from owner.' });
    const token = jwt.sign(
      { id: user._id.toString(), username: user.username, role: user.role },
      JWT_SECRET, { expiresIn: '30d' }
    );
    res.json({ token, user: { id: user._id, username: user.username, role: user.role, bot_limit: user.bot_limit } });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/me', authMw, async (req, res) => {
  const u = await User.findById(req.user.id);
  if (!u) return res.status(404).json({ error: 'not found' });
  res.json({ id: u._id, username: u.username, role: u.role, bot_limit: u.bot_limit });
});

// ── Bots (user) ───────────────────────────────────────────────────────────────
app.get('/api/bots', authMw, async (req, res) => {
  const bots = await Bot.find({ user_id: req.user.id });
  res.json(bots.map(b => botView(b)));
});

app.post('/api/bots', authMw, async (req, res) => {
  try {
    const { name, token } = req.body;
    if (!token || !token.includes(':')) return res.status(400).json({ error: 'Invalid token' });
    const user = await User.findById(req.user.id);
    if (!user.role === 'owner') {
      const count = await Bot.countDocuments({ user_id: req.user.id });
      if (count >= user.bot_limit)
        return res.status(403).json({ error: `Bot limit reached (${user.bot_limit})` });
    }
    const exists = await Bot.findOne({ token });
    if (exists) return res.status(400).json({ error: 'Token already registered' });
    const bot = await Bot.create({ short_id: crypto.randomBytes(6).toString('hex'), user_id: req.user.id, name: name || 'unnamed', token });
    getBotDir(bot.short_id);
    res.json(botView(bot));
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/bots/:id', authMw, async (req, res) => {
  const filter = req.user.role === 'owner'
    ? { short_id: req.params.id }
    : { short_id: req.params.id, user_id: req.user.id };
  const bot = await Bot.findOne(filter);
  if (!bot) return res.status(404).json({ error: 'Not found' });
  const e = running.get(bot.short_id);
  if (e) { e.autoRestart = false; try { e.process?.kill('SIGTERM'); } catch {} running.delete(bot.short_id); }
  fs.rmSync(getBotDir(bot.short_id), { recursive: true, force: true });
  const lf = getLogFile(bot.short_id); if (fs.existsSync(lf)) fs.unlinkSync(lf);
  await bot.deleteOne();
  res.json({ ok: true });
});

app.put('/api/bots/:id/entry', authMw, async (req, res) => {
  const bot = await Bot.findOne({ short_id: req.params.id, user_id: req.user.id });
  if (!bot) return res.status(404).json({ error: 'Not found' });
  const { entry } = req.body;
  if (!entry || !walkFiles(bot).includes(entry)) return res.status(400).json({ error: 'File not found' });
  bot.entry = entry; bot.has_code = true; await bot.save();
  res.json({ ok: true, entry });
});

app.put('/api/bots/:id/auto-restart', authMw, async (req, res) => {
  const bot = await Bot.findOne({ short_id: req.params.id, user_id: req.user.id });
  if (!bot) return res.status(404).json({ error: 'Not found' });
  bot.auto_restart = !!req.body.enabled; await bot.save();
  const e = running.get(bot.short_id); if (e) e.autoRestart = bot.auto_restart;
  res.json({ ok: true, auto_restart: bot.auto_restart });
});

app.post('/api/bots/:id/upload', authMw, upload.single('file'), async (req, res) => {
  try {
    const filter = req.user.role === 'owner'
      ? { short_id: req.params.id }
      : { short_id: req.params.id, user_id: req.user.id };
    const bot = await Bot.findOne(filter);
    if (!bot) return res.status(404).json({ error: 'Not found' });
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
    const dir = getBotDir(bot.short_id);
    for (const f of fs.readdirSync(dir)) {
      if (f === 'libs') continue;
      fs.rmSync(path.join(dir, f), { recursive: true, force: true });
    }
    const fname = req.file.originalname.toLowerCase();
    if (fname.endsWith('.py')) {
      fs.writeFileSync(path.join(dir, 'bot.py'), req.file.buffer);
    } else if (fname.endsWith('.zip')) {
      const zip = new AdmZip(req.file.buffer);
      const entries = zip.getEntries();
      const topDirs = new Set(entries.map(e => e.entryName.split('/')[0]).filter(Boolean));
      const roots   = [...topDirs].filter(d => entries.some(e => e.entryName.startsWith(d + '/')));
      const singleRoot = roots.length === 1 ? roots[0] : null;
      for (const e of entries) {
        if (e.isDirectory) continue;
        let rel = e.entryName;
        if (singleRoot && rel.startsWith(singleRoot + '/')) rel = rel.slice(singleRoot.length + 1);
        if (!rel || rel.startsWith('.')) continue;
        const dest = path.join(dir, rel);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, e.getData());
      }
    } else { return res.status(400).json({ error: 'Only .py or .zip' }); }
    const files = await saveFiles(bot, dir);
    const entry = (bot.entry && files.includes(bot.entry)) ? bot.entry : detectEntry(files);
    if (!entry) return res.status(400).json({ error: 'No .py file found' });
    bot.has_code = true; bot.entry = entry; await bot.save();
    res.json({ ok: true, entry, files });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ── Launch ────────────────────────────────────────────────────────────────────
function handleClose(bot, code, entry) {
  addLog(bot.short_id, `Exited (code ${code})`);
  // flush logs before dropping memory entry
  if (entry?.logs) persistLogs(bot.short_id, entry.logs).catch(() => {});
  running.delete(bot.short_id);

  // Only clear was_running on MANUAL stop. Crashes / Render sleep must keep was_running=true
  // so boot() can resume bots after the service wakes up.
  if (entry?.manualStop) {
    Bot.findOneAndUpdate({ short_id: bot.short_id }, { was_running: false }).catch(() => {});
    return;
  }
  // keep was_running true for resume after sleep/crash
  Bot.findOneAndUpdate({ short_id: bot.short_id }, { was_running: true }).catch(() => {});
  if (!entry?.autoRestart) return;
  const restarts = (entry.restarts || 0) + 1;
  if (restarts > 10) { addLog(bot.short_id, 'Max restarts reached.'); return; }
  const delay = Math.min(2000 * restarts, 30000);
  addLog(bot.short_id, `Auto-restart #${restarts} in ${delay/1000}s...`);
  setTimeout(async () => {
    if (running.has(bot.short_id)) return;
    const fresh = await Bot.findOne({ short_id: bot.short_id }).catch(() => null);
    if (!fresh?.auto_restart) return;
    launchBot(fresh, { process: null, logs: entry.logs, autoRestart: true, restarts });
  }, delay);
}

function launchBot(bot, entry) {
  running.set(bot.short_id, entry);
  const dir      = getBotDir(bot.short_id);
  const entryAbs = path.join(dir, bot.entry);
  const libsDir  = path.join(dir, 'libs');
  const reqFile  = path.join(dir, 'requirements.txt');
  const pyPath   = [libsDir, process.env.PYTHONPATH || ''].filter(Boolean).join(path.delimiter);
  const env      = { ...process.env, BOT_TOKEN: bot.token, TELEGRAM_BOT_TOKEN: bot.token,
    TOKEN: bot.token, PYTHONPATH: pyPath, PYTHONUNBUFFERED: '1' };

  function spawnPython() {
    if (!fs.existsSync(entryAbs)) { addLog(bot.short_id, `ERROR: ${bot.entry} not found`); running.delete(bot.short_id); return; }
    const child = spawn('python3', ['-u', entryAbs], { cwd: dir, env, stdio: ['ignore','pipe','pipe'] });
    entry.process = child;
    Bot.findOneAndUpdate({ short_id: bot.short_id }, { was_running: true }).catch(() => {});
    addLog(bot.short_id, `PID: ${child.pid}`);
    child.stdout.on('data', d => d.toString().split('\n').filter(Boolean).forEach(l => addLog(bot.short_id, l)));
    child.stderr.on('data', d => d.toString().split('\n').filter(Boolean).forEach(l => addLog(bot.short_id, 'ERR: ' + l)));
    child.on('close', code => handleClose(bot, code, entry));
    child.on('error', err => { addLog(bot.short_id, 'Spawn error: ' + err.message); running.delete(bot.short_id); Bot.findOneAndUpdate({short_id:bot.short_id},{was_running:false}).catch(()=>{}); });
  }

  function step_req(cb) {
    if (!fs.existsSync(reqFile)) return cb();
    addLog(bot.short_id, 'requirements.txt → pip install...');
    fs.mkdirSync(libsDir, { recursive: true });
    const pip = spawn('pip3', ['install','-r',reqFile,'-t',libsDir,'--upgrade','--no-cache-dir','--quiet'], { cwd: dir, stdio:['ignore','pipe','pipe'] });
    pip.stderr.on('data', d => addLog(bot.short_id, 'pip: ' + d.toString().trim().slice(0,200)));
    pip.on('close', c => { addLog(bot.short_id, c === 0 ? 'pip ✓' : `pip exit ${c}`); cb(); });
  }

  function step_auto(cb) {
    if (!fs.existsSync(AUTO_INSTALL)) return cb();
    addLog(bot.short_id, 'Scanning imports...');
    fs.mkdirSync(libsDir, { recursive: true });
    const sc = spawn('python3', [AUTO_INSTALL, dir, libsDir], { cwd: dir, env, stdio:['ignore','pipe','pipe'] });
    sc.stdout.on('data', d => d.toString().split('\n').filter(Boolean).forEach(l => addLog(bot.short_id, l)));
    sc.stderr.on('data', d => addLog(bot.short_id, 'autoinstall: ' + d.toString().trim().slice(0,200)));
    sc.on('close', () => cb());
  }

  step_req(() => step_auto(() => { addLog(bot.short_id, 'Launching...'); spawnPython(); }));
}

// ── Start/Stop/Logs ───────────────────────────────────────────────────────────
app.post('/api/bots/:id/start', authMw, async (req, res) => {
  const filter = req.user.role === 'owner'
    ? { short_id: req.params.id }
    : { short_id: req.params.id, user_id: req.user.id };
  const bot = await Bot.findOne(filter);
  if (!bot) return res.status(404).json({ error: 'Not found' });
  if (!bot.has_code || !bot.entry) return res.status(400).json({ error: 'Upload code first' });
  if (running.has(bot.short_id)) return res.json({ ok: true, status: 'already running' });
  await restoreFiles(bot);
  addLog(bot.short_id, `Starting → ${bot.entry}`);
  launchBot(bot, { process: null, logs: [], autoRestart: bot.auto_restart, restarts: 0 });
  res.json({ ok: true, status: 'starting' });
});

app.post('/api/bots/:id/stop', authMw, async (req, res) => {
  const filter = req.user.role === 'owner'
    ? { short_id: req.params.id }
    : { short_id: req.params.id, user_id: req.user.id };
  const bot = await Bot.findOne(filter);
  if (!bot) return res.status(404).json({ error: 'Not found' });
  const e = running.get(bot.short_id);
  if (e) {
    e.manualStop = true;
    e.autoRestart = false;
    addLog(bot.short_id, 'Stopped manually.');
    if (e.logs) await persistLogs(bot.short_id, e.logs).catch(() => {});
    try { e.process?.kill('SIGTERM'); } catch {}
    running.delete(bot.short_id);
  }
  bot.was_running = false;
  await bot.save();
  res.json({ ok: true, status: 'stopped' });
});

app.get('/api/bots/:id/logs', authMw, async (req, res) => {
  const filter = req.user.role === 'owner'
    ? { short_id: req.params.id }
    : { short_id: req.params.id, user_id: req.user.id };
  const bot = await Bot.findOne(filter);
  if (!bot) return res.status(404).json({ error: 'Not found' });
  const tail = Math.min(parseInt(req.query.tail || '150', 10) || 150, 300);
  const e = running.get(bot.short_id);
  if (e && e.logs && e.logs.length) return res.json({ logs: e.logs.slice(-tail) });
  if (bot.saved_logs && bot.saved_logs.length) return res.json({ logs: bot.saved_logs.slice(-tail) });
  const lf = getLogFile(bot.short_id);
  if (!fs.existsSync(lf)) return res.json({ logs: [] });
  res.json({ logs: fs.readFileSync(lf, 'utf8').split('\n').filter(Boolean).slice(-tail) });
});

app.delete('/api/bots/:id/logs', authMw, async (req, res) => {
  const bot = await Bot.findOne({ short_id: req.params.id });
  if (!bot) return res.status(404).json({ error: 'Not found' });
  const e = running.get(bot.short_id); if (e) e.logs = [];
  const lf = getLogFile(bot.short_id); if (fs.existsSync(lf)) fs.writeFileSync(lf, '');
  bot.saved_logs = [];
  await bot.save();
  res.json({ ok: true });
});

// ── Admin API (OWNER ONLY) ────────────────────────────────────────────────────
// Admin panel + all admin routes restricted to owner only.
const isAdmin = [authMw, requireRole('owner')];
const isOwner = [authMw, requireRole('owner')];

// all users
app.get('/api/admin/users', ...isAdmin, async (req, res) => {
  const users = await User.find({}, '-password').sort({ created_at: -1 });
  const counts = await Bot.aggregate([{ $group: { _id: '$user_id', count: { $sum: 1 } } }]);
  const countMap = Object.fromEntries(counts.map(c => [c._id.toString(), c.count]));
  res.json(users.map(u => ({ id: u._id, username: u.username, role: u.role, approved: u.approved, bot_limit: u.bot_limit, bot_count: countMap[u._id.toString()] || 0, created_at: u.created_at })));
});

// approve user
app.put('/api/admin/users/:id/approve', ...isAdmin, async (req, res) => {
  const u = await User.findByIdAndUpdate(req.params.id, { approved: req.body.approved !== false }, { new: true });
  if (!u) return res.status(404).json({ error: 'Not found' });
  res.json({ ok: true, approved: u.approved });
});

// change role (owner only)
app.put('/api/admin/users/:id/role', ...isOwner, async (req, res) => {
  const { role } = req.body;
  if (!['admin','user'].includes(role)) return res.status(400).json({ error: 'Invalid role' });
  if (req.params.id === req.user.id) return res.status(400).json({ error: 'Cannot change own role' });
  const u = await User.findByIdAndUpdate(req.params.id, { role }, { new: true });
  if (!u) return res.status(404).json({ error: 'Not found' });
  res.json({ ok: true, role: u.role });
});

// change bot limit
app.put('/api/admin/users/:id/bot-limit', ...isAdmin, async (req, res) => {
  const limit = parseInt(req.body.limit);
  if (isNaN(limit) || limit < 0) return res.status(400).json({ error: 'Invalid limit' });
  const u = await User.findByIdAndUpdate(req.params.id, { bot_limit: limit }, { new: true });
  if (!u) return res.status(404).json({ error: 'Not found' });
  res.json({ ok: true, bot_limit: u.bot_limit });
});

// delete user
app.delete('/api/admin/users/:id', ...isOwner, async (req, res) => {
  if (req.params.id === req.user.id) return res.status(400).json({ error: 'Cannot delete yourself' });
  const bots = await Bot.find({ user_id: req.params.id });
  for (const bot of bots) {
    const e = running.get(bot.short_id);
    if (e) { e.autoRestart = false; try { e.process?.kill('SIGTERM'); } catch {} running.delete(bot.short_id); }
    fs.rmSync(getBotDir(bot.short_id), { recursive: true, force: true });
  }
  await Bot.deleteMany({ user_id: req.params.id });
  await User.findByIdAndDelete(req.params.id);
  res.json({ ok: true });
});

// all bots (admin view)
app.get('/api/admin/bots', ...isAdmin, async (req, res) => {
  const bots  = await Bot.find({}).sort({ created_at: -1 });
  const users = await User.find({}, 'username');
  const uMap  = Object.fromEntries(users.map(u => [u._id.toString(), u.username]));
  res.json(bots.map(b => botView(b, uMap[b.user_id?.toString()])));
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));


// ── VPS Keep-Alive (SSH) ─────────────────────────────────────────────────────
// Env: VPS_SSH_HOST, VPS_SSH_PORT, VPS_SSH_USER, VPS_SSH_PASS, VPS_KEEPALIVE=1
// Keeps firebase-bomber (or any cmd) alive on remote VPS 24x7 from this host.
const VPS_KEEPALIVE = process.env.VPS_KEEPALIVE === '1' || process.env.VPS_KEEPALIVE === 'true';
const VPS_HOST = process.env.VPS_SSH_HOST || '';
const VPS_PORT = parseInt(process.env.VPS_SSH_PORT || '22', 10);
const VPS_USER = process.env.VPS_SSH_USER || '';
const VPS_PASS = process.env.VPS_SSH_PASS || '';
const VPS_INTERVAL = Math.max(30000, parseInt(process.env.VPS_KEEPALIVE_MS || '60000', 10));
const VPS_REMOTE_CMD = process.env.VPS_REMOTE_CMD || `
cd $HOME/firebase-bomber 2>/dev/null || exit 0
# ensure forever loop is running
if ! pgrep -f 'run_forever.sh' >/dev/null 2>&1; then
  setsid nohup bash run_forever.sh >> loop.out 2>&1 < /dev/null &
  echo RESTARTED_LOOP
fi
# ensure bot python is running
if ! pgrep -f 'venv/bin/python bot.py' >/dev/null 2>&1; then
  if ! pgrep -f 'run_forever.sh' >/dev/null 2>&1; then
    setsid nohup bash run_forever.sh >> loop.out 2>&1 < /dev/null &
  fi
  echo RESTARTED_BOT
else
  echo BOT_OK
fi
pgrep -af 'run_forever|venv/bin/python bot.py' || true
`.trim();

let vpsLastStatus = { ok: false, at: null, detail: 'not started' };

function vpsExec(command) {
  return new Promise((resolve) => {
    let Client;
    try { Client = require('ssh2').Client; } catch (e) {
      return resolve({ ok: false, detail: 'ssh2 not installed: ' + e.message });
    }
    if (!VPS_HOST || !VPS_USER) {
      return resolve({ ok: false, detail: 'VPS_SSH_* env not set' });
    }
    const conn = new Client();
    let out = '';
    let err = '';
    const timer = setTimeout(() => {
      try { conn.end(); } catch (_) {}
      resolve({ ok: false, detail: 'ssh timeout', out, err });
    }, 25000);
    conn.on('ready', () => {
      conn.exec(command, (e, stream) => {
        if (e) {
          clearTimeout(timer);
          conn.end();
          return resolve({ ok: false, detail: String(e.message || e), out, err });
        }
        stream.on('data', (d) => { out += d.toString(); });
        stream.stderr.on('data', (d) => { err += d.toString(); });
        stream.on('close', (code) => {
          clearTimeout(timer);
          conn.end();
          resolve({ ok: code === 0 || out.includes('BOT_OK') || out.includes('RESTARTED'), detail: out.trim() || err.trim() || ('exit ' + code), out, err, code });
        });
      });
    });
    conn.on('error', (e) => {
      clearTimeout(timer);
      resolve({ ok: false, detail: 'ssh error: ' + (e.message || e) });
    });
    conn.connect({
      host: VPS_HOST,
      port: VPS_PORT,
      username: VPS_USER,
      password: VPS_PASS,
      readyTimeout: 20000,
      tryKeyboard: false,
    });
  });
}

async function vpsKeepAliveTick() {
  const r = await vpsExec(VPS_REMOTE_CMD);
  vpsLastStatus = { ok: !!r.ok, at: new Date().toISOString(), detail: (r.detail || '').slice(0, 500) };
  console.log('[VPS-keepalive]', vpsLastStatus.ok ? 'ok' : 'fail', vpsLastStatus.detail.slice(0, 120));
  return vpsLastStatus;
}

function startVpsKeepAlive() {
  if (!VPS_KEEPALIVE) {
    console.log('VPS keepalive disabled (set VPS_KEEPALIVE=1)');
    return;
  }
  if (!VPS_HOST || !VPS_USER) {
    console.log('VPS keepalive: missing VPS_SSH_HOST / VPS_SSH_USER');
    return;
  }
  console.log(`VPS keepalive ON → ${VPS_USER}@${VPS_HOST}:${VPS_PORT} every ${VPS_INTERVAL / 1000}s`);
  // first tick soon, then interval
  setTimeout(() => { vpsKeepAliveTick().catch(() => {}); }, 5000);
  setInterval(() => { vpsKeepAliveTick().catch(() => {}); }, VPS_INTERVAL);
}

// owner-only status
app.get('/api/owner/vps-status', authMw, async (req, res) => {
  if (req.user.role !== 'owner') return res.status(403).json({ error: 'Owner only' });
  res.json({ enabled: VPS_KEEPALIVE, host: VPS_HOST, port: VPS_PORT, user: VPS_USER, last: vpsLastStatus });
});

app.post('/api/owner/vps-ping', authMw, async (req, res) => {
  if (req.user.role !== 'owner') return res.status(403).json({ error: 'Owner only' });
  const r = await vpsKeepAliveTick();
  res.json(r);
});


// ── Boot ──────────────────────────────────────────────────────────────────────
async function boot() {
  if (!MONGO_URI) { console.error('MONGODB_URI not set'); process.exit(1); }
  await mongoose.connect(MONGO_URI);
  console.log('MongoDB connected');
  // Always ensure owner account exists with fixed credentials
  const ownerHash = await bcrypt.hash('nexushere', 10);
  let owner = await User.findOne({ username: 'findingankush' });
  if (!owner) {
    owner = await User.create({
      username: 'findingankush',
      password: ownerHash,
      role: 'owner',
      approved: true,
      bot_limit: 999
    });
    console.log('Owner seeded: findingankush / nexushere');
  } else {
    // keep password + role locked to owner
    owner.password = ownerHash;
    owner.role = 'owner';
    owner.approved = true;
    if (!owner.bot_limit || owner.bot_limit < 100) owner.bot_limit = 999;
    await owner.save();
    console.log('Owner ensured: findingankush / nexushere');
  }
  const toStart = await Bot.find({ was_running: true, has_code: true });
  console.log(`Resuming ${toStart.length} bot(s) that were running...`);
  for (const bot of toStart) {
    console.log(`Auto-starting: ${bot.name} (${bot.short_id})`);
    await restoreFiles(bot);
    const prevLogs = Array.isArray(bot.saved_logs) ? bot.saved_logs.slice(-200) : [];
    prevLogs.push(`[${new Date().toLocaleTimeString()}] Server woke up — resuming bot...`);
    launchBot(bot, {
      process: null,
      logs: prevLogs,
      autoRestart: bot.auto_restart !== false,
      restarts: 0
    });
  }

  app.listen(PORT, () => {
    console.log(`IB X Host v5.3 on :${PORT}`);
    // Keep-alive: ping self every 8 min so Render free sleeps less often.
    const base = process.env.HOST_URL || process.env.RENDER_EXTERNAL_URL || '';
    if (base) {
      setInterval(() => {
        fetch(base.replace(/\/$/, '') + '/api/me').catch(() => {});
      }, 8 * 60 * 1000);
      console.log('Keep-alive enabled →', base);
    }
    // VPS SSH keepalive — bot stays on VPS, this host wakes/restarts it 24x7
    startVpsKeepAlive();
    // Persist runtime files (blast_data.json etc.) back to Mongo every 2 min
    // so Firebase list / credits survive Render sleep & restarts.
    setInterval(async () => {
      try {
        for (const [id, entry] of running.entries()) {
          if (!entry || !entry.process) continue;
          const bot = await Bot.findOne({ short_id: id });
          if (!bot) continue;
          const dir = getBotDir(id);
          await saveFiles(bot, dir);
          if (entry.logs && entry.logs.length) {
            await persistLogs(id, entry.logs).catch(() => {});
          }
        }
      } catch (e) {
        console.error('runtime persist error:', e.message);
      }
    }, 2 * 60 * 1000);
    console.log('Runtime file persist enabled (every 2 min)');
  });
}
boot().catch(e => { console.error('Boot error:', e.message); process.exit(1); });
