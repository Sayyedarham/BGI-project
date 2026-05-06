const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const path = require('path');

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const DB_FILE = path.join(DATA_DIR, 'users.json');
const sessions = new Map();

const mimeTypes = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

function ensureDatabase() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR);
  if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify({ users: [] }, null, 2));
}

function readDatabase() {
  ensureDatabase();
  return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
}

function writeDatabase(database) {
  fs.writeFileSync(DB_FILE, JSON.stringify(database, null, 2));
}

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function collectBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
      if (body.length > 1_000_000) {
        req.destroy();
        reject(new Error('Request body too large'));
      }
    });
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
  });
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  return { salt, hash };
}

function verifyPassword(password, user) {
  const attempted = hashPassword(password, user.salt).hash;
  return crypto.timingSafeEqual(Buffer.from(attempted, 'hex'), Buffer.from(user.passwordHash, 'hex'));
}

function parseCookies(req) {
  return (req.headers.cookie || '').split(';').reduce((cookies, item) => {
    const [key, ...value] = item.trim().split('=');
    if (key) cookies[key] = decodeURIComponent(value.join('='));
    return cookies;
  }, {});
}

function publicUser(user) {
  return {
    id: user.id,
    name: user.name,
    phone: user.phone,
    email: user.email,
    profilePhoto: user.profilePhoto || '',
    emergency: user.emergency,
    registeredAt: user.registeredAt,
    signedInAt: user.signedInAt
  };
}

function normalizePhone(phone) {
  return String(phone || '').replace(/[^\d+]/g, '');
}

function normalizeEmergencyContacts(emergency) {
  if (!emergency) return [];

  if (typeof emergency === 'string') {
    const phone = emergency.trim();
    return phone ? [{ name: '', relation: '', phone, email: '' }] : [];
  }

  const contacts = Array.isArray(emergency) ? emergency : [emergency];
  return contacts
    .map(contact => ({
      name: String(contact.name || '').trim(),
      relation: String(contact.relation || '').trim(),
      phone: String(contact.phone || '').trim(),
      email: String(contact.email || '').trim().toLowerCase()
    }))
    .filter(contact => contact.name || contact.relation || contact.phone || contact.email);
}

function normalizeProfilePhoto(profilePhoto) {
  const photo = String(profilePhoto || '').trim();
  if (!photo) return '';

  if (!/^data:image\/(png|jpeg|jpg|webp);base64,[a-z0-9+/=]+$/i.test(photo)) {
    throw new Error('Profile photo must be a PNG, JPG, or WebP image.');
  }

  if (photo.length > 800_000) {
    throw new Error('Profile photo is too large. Please choose a smaller image.');
  }

  return photo;
}

function createSession(res, userId) {
  const sessionId = crypto.randomBytes(32).toString('hex');
  sessions.set(sessionId, { userId, createdAt: Date.now() });
  res.setHeader('Set-Cookie', `hereIAmSession=${sessionId}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400`);
}

function clearSession(req, res) {
  const cookies = parseCookies(req);
  if (cookies.hereIAmSession) sessions.delete(cookies.hereIAmSession);
  res.setHeader('Set-Cookie', 'hereIAmSession=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
}

function currentUser(req) {
  const sessionId = parseCookies(req).hereIAmSession;
  const session = sessionId ? sessions.get(sessionId) : null;
  if (!session) return null;

  const database = readDatabase();
  return database.users.find(user => user.id === session.userId) || null;
}

async function handleApi(req, res) {
  try {
    if (req.method === 'POST' && req.url === '/api/register') {
      const body = await collectBody(req);
      const name = String(body.name || '').trim();
      const phone = String(body.phone || '').trim();
      const email = String(body.email || '').trim().toLowerCase();
      const emergencyName = String(body.emergencyName || '').trim();
      const emergencyRelation = String(body.emergencyRelation || '').trim();
      const emergencyPhone = String(body.emergencyPhone || '').trim();
      const emergencyEmail = String(body.emergencyEmail || '').trim().toLowerCase();
      const password = String(body.password || '');

      if (!name || !phone || !email || !emergencyName || !emergencyRelation || !emergencyPhone || !emergencyEmail || password.length < 6) {
        return sendJson(res, 400, { message: 'Please complete all fields. Password must be at least 6 characters.' });
      }

      const database = readDatabase();
      if (database.users.some(user => user.email === email)) {
        return sendJson(res, 409, { message: 'An account already exists for this email.' });
      }
      if (database.users.some(user => normalizePhone(user.phone) === normalizePhone(phone))) {
        return sendJson(res, 409, { message: 'An account already exists for this mobile number.' });
      }

      const passwordData = hashPassword(password);
      const user = {
        id: crypto.randomUUID(),
        name,
        phone,
        email,
        emergency: [{
          name: emergencyName,
          relation: emergencyRelation,
          phone: emergencyPhone,
          email: emergencyEmail
        }],
        salt: passwordData.salt,
        passwordHash: passwordData.hash,
        profilePhoto: '',
        registeredAt: new Date().toISOString(),
        signedInAt: null
      };

      database.users.push(user);
      writeDatabase(database);
      return sendJson(res, 201, { message: 'Registration successful.', user: publicUser(user) });
    }

    if (req.method === 'POST' && req.url === '/api/login') {
      const body = await collectBody(req);
      const identifier = String(body.identifier || body.email || '').trim();
      const password = String(body.password || '');
      const database = readDatabase();
      const normalizedIdentifier = normalizePhone(identifier);
      const emailIdentifier = identifier.toLowerCase();
      const user = database.users.find(item =>
        item.email === emailIdentifier || normalizePhone(item.phone) === normalizedIdentifier
      );

      if (!user || !verifyPassword(password, user)) {
        return sendJson(res, 401, { message: 'Email/mobile number or password is incorrect.' });
      }

      user.signedInAt = new Date().toISOString();
      writeDatabase(database);
      createSession(res, user.id);
      return sendJson(res, 200, { message: 'Login successful.', user: publicUser(user) });
    }

    if (req.method === 'GET' && req.url === '/api/me') {
      const user = currentUser(req);
      if (!user) return sendJson(res, 401, { message: 'Please login first.' });
      return sendJson(res, 200, { user: publicUser(user) });
    }

    if (req.method === 'PUT' && req.url === '/api/profile') {
      const sessionUser = currentUser(req);
      if (!sessionUser) return sendJson(res, 401, { message: 'Please login first.' });

      const body = await collectBody(req);
      const name = String(body.name || '').trim();
      const phone = String(body.phone || '').trim();
      const emergency = normalizeEmergencyContacts(body.emergency);
      const profilePhoto = normalizeProfilePhoto(body.profilePhoto);

      if (!name || !phone) {
        return sendJson(res, 400, { message: 'Name and phone number are required.' });
      }

      const database = readDatabase();
      const user = database.users.find(item => item.id === sessionUser.id);
      if (!user) return sendJson(res, 404, { message: 'User not found.' });

      user.name = name;
      user.phone = phone;
      user.emergency = emergency;
      user.profilePhoto = profilePhoto;
      writeDatabase(database);

      return sendJson(res, 200, { message: 'Profile updated.', user: publicUser(user) });
    }

    if (req.method === 'POST' && req.url === '/api/logout') {
      clearSession(req, res);
      return sendJson(res, 200, { message: 'Logged out.' });
    }

    return sendJson(res, 404, { message: 'API route not found.' });
  } catch (error) {
    return sendJson(res, 500, { message: error.message || 'Server error.' });
  }
}

function serveStatic(req, res) {
  const requestedPath = decodeURIComponent(new URL(req.url, `http://${req.headers.host}`).pathname);
  let routePath = requestedPath === '/' ? '/index.html' : requestedPath;

  if (!path.extname(routePath)) {
    routePath = `${routePath}.html`;
  }

  const safePath = path.normalize(routePath).replace(/^[/\\]+/, '').replace(/^(\.\.[/\\])+/, '');
  const filePath = path.join(ROOT, safePath);

  if (!filePath.startsWith(ROOT)) {
    res.writeHead(403);
    return res.end('Forbidden');
  }

  fs.readFile(filePath, (error, content) => {
    if (error) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Not found');
    }

    const type = mimeTypes[path.extname(filePath)] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': type });
    res.end(content);
  });
}

ensureDatabase();

http.createServer((req, res) => {
  if (req.url.startsWith('/api/')) {
    handleApi(req, res);
  } else {
    serveStatic(req, res);
  }
}).listen(PORT, () => {
  console.log(`Here I Am server running at http://localhost:${PORT}`);
});
