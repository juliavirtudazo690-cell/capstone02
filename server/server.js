const express = require('express');
const cors = require('cors');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(__dirname, 'uploads');

const USERS_FILE = path.join(DATA_DIR, 'users.json');
const FILES_FILE = path.join(DATA_DIR, 'files.json');
const INVITES_FILE = path.join(DATA_DIR, 'invites.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');

const authorizedTeachers = [
  "Via Marie Joy P. Corpuz",
  "Mary Dee M. Cutamora",
  "Angeli V. Bernido",
  "Jun Carlo Joseph P. Corpuz",
  "Israel C. Bual",
  "Marieflor I. Briones",
  "Rosalie G. Caybot",
  "Carl Dave O. Gultia",
  "Maria Fe S. Ballarin",
  "Clarrise Gillian A. Musio"
];

function ensureDir(dirPath) {
  if (!fs.existsSync(dirPath)) {
    fs.mkdirSync(dirPath, { recursive: true });
  }
}

function readJson(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    const raw = fs.readFileSync(filePath, 'utf8');
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function writeJson(filePath, data) {
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
}

ensureDir(DATA_DIR);
ensureDir(UPLOAD_DIR);

let users = readJson(USERS_FILE, {});
let files = readJson(FILES_FILE, []);
let invites = readJson(INVITES_FILE, []);
let sessions = readJson(SESSIONS_FILE, {});

function saveUsers() { writeJson(USERS_FILE, users); }
function saveFiles() { writeJson(FILES_FILE, files); }
function saveInvites() { writeJson(INVITES_FILE, invites); }
function saveSessions() { writeJson(SESSIONS_FILE, sessions); }

const app = express();
app.use(cors());
app.use(express.json({ limit: '1mb' }));

const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, UPLOAD_DIR);
  },
  filename: function (req, file, cb) {
    const id = crypto.randomBytes(12).toString('hex');
    req.fileId = id;
    const ext = path.extname(file.originalname || '');
    cb(null, `${id}${ext}`);
  }
});

const upload = multer({ storage });

function getToken(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  if (req.query && req.query.token) return String(req.query.token);
  return '';
}

function requireAuth(req, res, next) {
  const token = getToken(req);
  if (!token || !sessions[token]) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  req.user = sessions[token];
  req.token = token;
  return next();
}

function toPublicFile(file) {
  return {
    id: file.id,
    name: file.name,
    role: file.role,
    subject: file.subject,
    grade: file.grade,
    topic: file.topic,
    fileTitle: file.fileTitle,
    fileName: file.fileName,
    date: file.date,
    wall: file.wall,
    order: file.order,
    fileUrl: `/files/${file.id}`,
    fileMime: file.fileMime,
    fileSize: file.fileSize
  };
}

function isVerifiedTeacherName(name) {
  return authorizedTeachers.includes(name);
}

app.post('/api/register', async (req, res) => {
  const { name, password, role, inviteCode } = req.body || {};
  const trimmedName = String(name || '').trim();
  const trimmedRole = String(role || '').trim();

  if (!trimmedName || !password || !trimmedRole) {
    return res.status(400).json({ error: 'Missing required fields.' });
  }
  if (users[trimmedName]) {
    return res.status(409).json({ error: 'User already exists.' });
  }
  if (trimmedRole !== 'student' && trimmedRole !== 'teacher') {
    return res.status(400).json({ error: 'Invalid role.' });
  }

  if (trimmedRole === 'student') {
    const code = String(inviteCode || '').trim();
    if (!code) return res.status(400).json({ error: 'Invite code required.' });
    const match = invites.find(ic =>
      ic.code === code &&
      ic.name &&
      ic.name.toLowerCase() === trimmedName.toLowerCase() &&
      !ic.used
    );
    if (!match) return res.status(400).json({ error: 'Invalid or used invite code.' });
    match.used = true;
    match.usedBy = trimmedName;
    match.usedAt = new Date().toISOString();
    saveInvites();
  }

  const passwordHash = await bcrypt.hash(password, 10);
  users[trimmedName] = {
    passwordHash,
    role: trimmedRole,
    createdAt: new Date().toISOString(),
    verifiedTeacher: trimmedRole === 'teacher' ? isVerifiedTeacherName(trimmedName) : false
  };
  saveUsers();
  return res.json({ ok: true });
});

app.post('/api/login', async (req, res) => {
  const { name, password } = req.body || {};
  const trimmedName = String(name || '').trim();
  if (!trimmedName || !password) {
    return res.status(400).json({ error: 'Missing credentials.' });
  }
  const user = users[trimmedName];
  if (!user) return res.status(404).json({ error: 'User not found.' });
  const match = await bcrypt.compare(password, user.passwordHash || '');
  if (!match) return res.status(401).json({ error: 'Incorrect password.' });

  const token = crypto.randomBytes(24).toString('hex');
  sessions[token] = { name: trimmedName, role: user.role, createdAt: new Date().toISOString() };
  saveSessions();
  return res.json({ token, user: { name: trimmedName, role: user.role } });
});

app.get('/api/me', requireAuth, (req, res) => {
  res.json({ name: req.user.name, role: req.user.role });
});

app.post('/api/logout', requireAuth, (req, res) => {
  delete sessions[req.token];
  saveSessions();
  res.json({ ok: true });
});

app.get('/api/files', requireAuth, (req, res) => {
  const payload = files
    .filter(f => f.wall !== 'personal' || f.name === req.user.name)
    .map(toPublicFile);
  res.json(payload);
});

app.post('/api/files', requireAuth, upload.single('file'), (req, res) => {
  const { subject, grade, topic, fileTitle, wall } = req.body || {};
  if (!req.file) return res.status(400).json({ error: 'File required.' });
  const allowed = [
    'application/pdf',
    'image/jpeg',
    'image/png',
    'image/gif',
    'image/bmp',
    'image/webp'
  ];
  if (!allowed.includes(req.file.mimetype)) {
    try { fs.unlinkSync(req.file.path); } catch (e) {}
    return res.status(400).json({ error: 'Unsupported file type.' });
  }

  const id = req.fileId;
  const meta = {
    id,
    name: req.user.name,
    role: req.user.role,
    subject: subject || '',
    grade: grade || '',
    topic: topic || '',
    fileTitle: fileTitle || req.file.originalname,
    fileName: req.file.originalname,
    fileMime: req.file.mimetype,
    fileSize: req.file.size,
    date: new Date().toISOString(),
    wall: wall || 'student',
    order: Date.now(),
    filePath: req.file.path
  };
  files.push(meta);
  saveFiles();
  res.json(toPublicFile(meta));
});

app.post('/api/files/reorder', requireAuth, (req, res) => {
  if (req.user.role !== 'teacher') return res.status(403).json({ error: 'Forbidden' });
  const { orders } = req.body || {};
  if (!Array.isArray(orders)) return res.status(400).json({ error: 'orders required' });
  orders.forEach(item => {
    const file = files.find(f => f.id === item.id);
    if (file) file.order = item.order;
  });
  saveFiles();
  res.json({ ok: true });
});

app.post('/api/files/:id/personal', requireAuth, (req, res) => {
  const file = files.find(f => f.id === req.params.id);
  if (!file) return res.status(404).json({ error: 'File not found' });
  const newId = crypto.randomBytes(12).toString('hex');
  const meta = {
    ...file,
    id: newId,
    name: req.user.name,
    role: req.user.role,
    wall: 'personal',
    date: new Date().toISOString(),
    order: Date.now()
  };
  files.push(meta);
  saveFiles();
  res.json(toPublicFile(meta));
});

app.get('/files/:id', requireAuth, (req, res) => {
  const file = files.find(f => f.id === req.params.id);
  if (!file) return res.status(404).send('Not found');
  if (file.wall === 'personal' && file.name !== req.user.name) {
    return res.status(403).send('Forbidden');
  }
  res.sendFile(path.resolve(file.filePath));
});

app.get('/api/invites', requireAuth, (req, res) => {
  if (req.user.role !== 'teacher') return res.status(403).json({ error: 'Forbidden' });
  const list = invites.filter(ic => ic.teacher === req.user.name);
  res.json(list);
});

app.post('/api/invites', requireAuth, (req, res) => {
  if (req.user.role !== 'teacher') return res.status(403).json({ error: 'Forbidden' });
  if (!isVerifiedTeacherName(req.user.name)) return res.status(403).json({ error: 'Teacher not verified' });
  const names = Array.isArray(req.body?.names) ? req.body.names : [];
  if (!names.length) return res.status(400).json({ error: 'Names required' });

  const created = [];
  names.forEach(raw => {
    const name = String(raw || '').trim();
    if (!name) return;
    let code;
    do {
      code = crypto.randomBytes(4).toString('hex').slice(0, 8).toUpperCase();
    } while (invites.find(ic => ic.code === code));
    const obj = {
      code,
      teacher: req.user.name,
      name,
      createdAt: new Date().toISOString(),
      used: false
    };
    invites.push(obj);
    created.push(obj);
  });
  saveInvites();
  res.json(created);
});

app.get('/api/invites/download', requireAuth, (req, res) => {
  if (req.user.role !== 'teacher') return res.status(403).send('Forbidden');
  const list = invites.filter(ic => ic.teacher === req.user.name);
  const content = list.map(ic => `${ic.code}\t${ic.name}\t${ic.teacher}\t${ic.createdAt}\t${ic.used ? 'USED' : 'UNUSED'}`).join('\n');
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(content);
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
