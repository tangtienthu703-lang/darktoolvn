// server.js: máy chủ DARKTOOL
// Chỉ dùng thư viện có sẵn của Node.js, không cần cài thêm gói nào.
// Chạy: node server.js  rồi mở http://localhost:3000
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const HOST = '0.0.0.0';

const DIR = __dirname;
const DATA_FILE = process.env.DATA_FILE || path.join(DIR, 'data.json');
const PUBLIC_FILES = { '/': 'index.html', '/index.html': 'index.html', '/music.mp3': 'music.mp3' };
const MIME = { '.html': 'text/html; charset=utf-8', '.mp3': 'audio/mpeg' };
const CATEGORIES = ['tool', 'upgrade', 'ux', 'bug', 'idea'];
const TOKEN_DAYS = 30;
const MAX_BODY = 3 * 1024 * 1024; // 3 MB, đủ cho ảnh bìa đã nén
const USER_RE = /^[A-Za-z0-9_.-]{3,24}$/;

// ---------- Lưu dữ liệu ----------
let db = { users: {}, posts: [], secret: '' };
if (fs.existsSync(DATA_FILE)) {
  try {
    db = { ...db, ...JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) };
  } catch (e) {
    // Không ghi đè file lỗi: đổi tên để giữ lại dữ liệu cũ
    fs.renameSync(DATA_FILE, DATA_FILE + '.hong-' + Date.now());
    console.error('data.json bị lỗi, đã chuyển sang file .hong-... và tạo file mới.');
  }
}
if (!db.secret) db.secret = crypto.randomBytes(32).toString('hex');
if (!Array.isArray(db.chat)) db.chat = [];

function saveNow() {
  try {
    fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
    const tmp = DATA_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db));
    fs.renameSync(tmp, DATA_FILE);
  } catch (e) {
    console.error('Lưu dữ liệu lỗi:', e.message);
  }
}
let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(saveNow, 300);
}
saveNow();
// Ghi nốt dữ liệu đang chờ trước khi tắt (Ctrl+C, đóng cửa sổ, hoặc kill)
['SIGINT', 'SIGTERM', 'SIGHUP'].forEach(sig => process.on(sig, () => { saveNow(); process.exit(0); }));

// ---------- Mật khẩu và phiên đăng nhập ----------
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { salt, hash: crypto.scryptSync(pw, salt, 64).toString('hex') };
}
function checkPassword(pw, user) {
  const h = crypto.scryptSync(pw, user.salt, 64);
  const ref = Buffer.from(user.hash, 'hex');
  return ref.length === h.length && crypto.timingSafeEqual(h, ref);
}
function makeToken(username) {
  const body = Buffer.from(JSON.stringify({ u: username, exp: Date.now() + TOKEN_DAYS * 864e5 })).toString('base64url');
  const sig = crypto.createHmac('sha256', db.secret).update(body).digest('base64url');
  return body + '.' + sig;
}
function readToken(token) {
  if (typeof token !== 'string' || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const good = crypto.createHmac('sha256', db.secret).update(body).digest('base64url');
  if (!sig || sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return null;
  try {
    const p = JSON.parse(Buffer.from(body, 'base64url').toString());
    if (!p.exp || p.exp < Date.now() || !db.users[p.u] || db.users[p.u].banned) return null;
    return p.u;
  } catch (e) {
    return null;
  }
}
function authUser(req) {
  const h = req.headers.authorization || '';
  return readToken(h.startsWith('Bearer ') ? h.slice(7) : '');
}

// ---------- Tiện ích ----------
const key = u => String(u ?? '').trim().toLowerCase();
const clean = (s, max) => String(s ?? '').trim().slice(0, max);

function send(res, code, obj) {
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(JSON.stringify(obj));
}
const fail = (res, code, msg) => send(res, code, { error: msg });

function readBody(req) {
  return new Promise((ok, err) => {
    let size = 0;
    const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > MAX_BODY) { err(new Error('TOO_LARGE')); req.destroy(); }
      else chunks.push(c);
    });
    req.on('end', () => {
      try { ok(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); }
      catch (e) { err(new Error('BAD_JSON')); }
    });
    req.on('error', err);
  });
}

// Giới hạn đăng nhập và đăng ký: tối đa 15 lần mỗi phút cho mỗi địa chỉ
// Trên Render mọi yêu cầu đi qua proxy: lấy IP thật từ X-Forwarded-For (phần tử cuối do proxy thêm vào)
function clientIp(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',').map(x => x.trim()).filter(Boolean);
  return xff.length ? xff[xff.length - 1] : req.socket.remoteAddress;
}
const hits = new Map();
// Dọn bộ nhớ: bỏ các IP không còn lượt gần đây
setInterval(() => {
  const now = Date.now();
  for (const [ip, list] of hits) {
    const live = list.filter(t => now - t < 60000);
    if (live.length) hits.set(ip, live); else hits.delete(ip);
  }
}, 5 * 60000).unref();
function limited(req, res) {
  const ip = clientIp(req), now = Date.now();
  const list = (hits.get(ip) || []).filter(t => now - t < 60000);
  list.push(now);
  hits.set(ip, list);
  if (list.length > 15) { fail(res, 429, 'Thử quá nhiều lần. Chờ một phút rồi thử lại.'); return true; }
  return false;
}

function publicProfile(k) {
  const u = db.users[k], pr = u.profile || {};
  const posts = db.posts.filter(p => p.author === k);
  return {
    username: k,
    name: pr.name || k,
    bio: pr.bio || '',
    web: pr.web || '',
    avatar: pr.avatar || '',
    cover: pr.cover || '',
    created: u.created,
    posts: posts.length,
    votes: posts.reduce((n, p) => n + p.votes.length, 0),
  };
}

// ---------- API ----------
async function handleApi(req, res, url) {
  const p = url.pathname, m = req.method;

  if (m === 'POST' && p === '/api/register') {
    if (limited(req, res)) return;
    const b = await readBody(req);
    const u = clean(b.username, 24), k = key(u), pw = String(b.password ?? '');
    if (!USER_RE.test(u)) return fail(res, 400, 'Tên đăng nhập 3 đến 24 ký tự: chữ, số, dấu gạch dưới, chấm hoặc gạch ngang.');
    if (pw.length < 6 || pw.length > 100) return fail(res, 400, 'Mật khẩu cần từ 6 đến 100 ký tự.');
    if (db.users[k]) return fail(res, 409, 'Tên đăng nhập này đã có người dùng.');
    db.users[k] = { ...hashPassword(pw), created: Date.now(), profile: {} };
    save();
    return send(res, 201, { token: makeToken(k), username: k });
  }

  if (m === 'POST' && p === '/api/login') {
    if (limited(req, res)) return;
    const b = await readBody(req);
    const k = key(b.username), user = db.users[k];
    if (!user || !checkPassword(String(b.password ?? ''), user)) return fail(res, 401, 'Sai tên đăng nhập hoặc mật khẩu.');
    if (user.banned) return fail(res, 403, 'Tài khoản này đã bị khóa.');
    return send(res, 200, { token: makeToken(k), username: k });
  }

  if (m === 'GET' && p === '/api/me') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Chưa đăng nhập.');
    return send(res, 200, { ...publicProfile(me), admin: isAdmin(me) });
  }

  if (m === 'PUT' && p === '/api/profile') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Chưa đăng nhập.');
    const b = await readBody(req), pr = db.users[me].profile;
    pr.name = clean(b.name, 40) || me;
    pr.bio = clean(b.bio, 160);
    let web = clean(b.web, 120);
    if (web && !/^https?:\/\//i.test(web)) web = 'https://' + web;
    pr.web = web;
    save();
    return send(res, 200, publicProfile(me));
  }

  if (m === 'PUT' && (p === '/api/avatar' || p === '/api/cover')) {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Chưa đăng nhập.');
    const b = await readBody(req), field = p === '/api/avatar' ? 'avatar' : 'cover';
    const data = String(b.dataUrl ?? '');
    if (!data) {
      delete db.users[me].profile[field];
    } else {
      if (!/^data:image\/(jpeg|png|webp);base64,/.test(data)) return fail(res, 400, 'Ảnh phải là JPG, PNG hoặc WebP.');
      if (data.length > 2.8 * 1024 * 1024) return fail(res, 413, 'Ảnh quá lớn, hãy chọn ảnh nhỏ hơn.');
      db.users[me].profile[field] = data;
    }
    save();
    return send(res, 200, publicProfile(me));
  }

  if (m === 'GET' && p === '/api/community') {
    const me = authUser(req);
    const cat = url.searchParams.get('category') || 'all';
    const sort = url.searchParams.get('sort') === 'new' ? 'new' : 'top';
    const list = db.posts
      .filter(x => cat === 'all' || x.category === cat)
      .slice()
      .sort((a, b) => sort === 'new' ? b.created - a.created : (b.votes.length - a.votes.length) || (b.created - a.created))
      .slice(0, 200);
    return send(res, 200, {
      posts: list.map(x => ({
        id: x.id, author: x.author, category: x.category, tool: x.tool, text: x.text,
        created: x.created, votes: x.votes.length,
        voted: !!me && x.votes.includes(me), mine: x.author === me,
      })),
    });
  }

  if (m === 'POST' && p === '/api/community') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để gửi góp ý.');
    if (postLimited(me)) return fail(res, 429, 'Bạn gửi góp ý quá nhanh. Thử lại sau vài phút.');
    const b = await readBody(req);
    const text = clean(b.text, 500);
    const category = CATEGORIES.includes(b.category) ? b.category : 'idea';
    if (text.length < 10) return fail(res, 400, 'Nội dung cần ít nhất 10 ký tự.');
    const post = {
      id: crypto.randomBytes(6).toString('hex'), author: me, category,
      tool: clean(b.tool, 60), text, created: Date.now(), votes: [me],
    };
    db.posts.unshift(post);
    save();
    return send(res, 201, { ok: true, id: post.id });
  }

  const vote = p.match(/^\/api\/community\/([a-f0-9]+)\/vote$/);
  if (m === 'POST' && vote) {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để ủng hộ.');
    const post = db.posts.find(x => x.id === vote[1]);
    if (!post) return fail(res, 404, 'Không tìm thấy góp ý.');
    post.votes = post.votes.includes(me) ? post.votes.filter(u => u !== me) : [...post.votes, me];
    save();
    return send(res, 200, { votes: post.votes.length, voted: post.votes.includes(me) });
  }

  const del = p.match(/^\/api\/community\/([a-f0-9]+)$/);
  if (m === 'DELETE' && del) {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Chưa đăng nhập.');
    const i = db.posts.findIndex(x => x.id === del[1]);
    if (i < 0) return fail(res, 404, 'Không tìm thấy góp ý.');
    if (db.posts[i].author !== me) return fail(res, 403, 'Chỉ người viết mới xóa được góp ý này.');
    db.posts.splice(i, 1);
    save();
    return send(res, 200, { ok: true });
  }

  if (m === 'GET' && p === '/api/youtube/search') {
    const q = (url.searchParams.get('q') || '').trim().slice(0, 100);
    if (q.length < 2) return fail(res, 400, 'Nhập ít nhất 2 ký tự.');
    if (!YT_KEY) return fail(res, 503, 'Máy chủ chưa cấu hình khóa YouTube (YOUTUBE_API_KEY).');

    const cacheKey = q.toLowerCase();
    const hit = ytCache.get(cacheKey);
    if (hit && Date.now() - hit.t < YT_CACHE_MS) return send(res, 200, { items: hit.items });

    // videoEmbeddable=true: chỉ lấy video cho phép nhúng, nên mọi kết quả đều phát được
    const params = new URLSearchParams({
      part: 'snippet',
      type: 'video',
      videoEmbeddable: 'true',
      videoSyndicated: 'true', // chỉ lấy video phát được ngoài youtube.com, giảm lỗi MV bị chặn
      maxResults: '12',
      q,
      key: YT_KEY,
    });
    let data;
    try {
      const r = await fetch('https://www.googleapis.com/youtube/v3/search?' + params);
      data = await r.json();
      if (!r.ok) {
        console.error('YouTube trả lỗi:', r.status, (data && data.error && data.error.message) || '');
        return fail(res, 502, 'YouTube đang từ chối yêu cầu, thử lại sau.');
      }
    } catch (e) {
      console.error('Không gọi được YouTube:', e.message);
      return fail(res, 502, 'Không kết nối được YouTube.');
    }

    const items = (data.items || [])
      .filter(it => it.id && it.id.videoId)
      .map(it => ({
        id: it.id.videoId,
        title: it.snippet.title,
        channel: it.snippet.channelTitle,
        thumb: ((it.snippet.thumbnails || {}).medium || (it.snippet.thumbnails || {}).default || {}).url || '',
      }));
    ytCache.set(cacheKey, { t: Date.now(), items });
    if (ytCache.size > 200) ytCache.delete(ytCache.keys().next().value);
    return send(res, 200, { items });
  }

  const up = p.match(/^\/api\/users\/([A-Za-z0-9_.-]{3,24})$/);
  if (m === 'GET' && up) {
    const k = key(up[1]);
    if (!db.users[k]) return fail(res, 404, 'Không tìm thấy người dùng này.');
    return send(res, 200, publicProfile(k));
  }

  if (m === 'PUT' && p === '/api/password') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Chưa đăng nhập.');
    const b = await readBody(req);
    if (!checkPassword(String(b.oldPassword ?? ''), db.users[me])) return fail(res, 401, 'Mật khẩu hiện tại không đúng.');
    const pw = String(b.newPassword ?? '');
    if (pw.length < 6 || pw.length > 100) return fail(res, 400, 'Mật khẩu mới cần từ 6 đến 100 ký tự.');
    Object.assign(db.users[me], hashPassword(pw));
    save();
    return send(res, 200, { ok: true });
  }

  if (m === 'DELETE' && p === '/api/account') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Chưa đăng nhập.');
    const b = await readBody(req);
    if (!checkPassword(String(b.password ?? ''), db.users[me])) return fail(res, 401, 'Mật khẩu không đúng.');
    delete db.users[me];
    db.posts = db.posts.filter(x => x.author !== me);
    db.chat = db.chat.filter(x => x.author !== me);
    db.posts.forEach(x => { x.votes = x.votes.filter(u => u !== me); });
    save();
    return send(res, 200, { ok: true });
  }

  if (m === 'GET' && p === '/api/admin/overview') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên mới xem được.');
    return send(res, 200, {
      users: Object.entries(db.users).map(([k, u]) => ({ username: k, created: u.created, banned: !!u.banned, admin: isAdmin(k) })).sort((a, b) => b.created - a.created).slice(0, 200),
      posts: db.posts.slice(0, 100).map(x => ({ id: x.id, author: x.author, tool: x.tool, text: x.text, created: x.created, votes: x.votes.length })),
      counts: { users: Object.keys(db.users).length, posts: db.posts.length, visits: (db.stats && db.stats.visits) || 0 },
    });
  }

  if (m === 'POST' && p === '/api/admin/ban') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.');
    const b = await readBody(req), k = key(b.username);
    if (!db.users[k]) return fail(res, 404, 'Không tìm thấy người dùng.');
    if (isAdmin(k)) return fail(res, 400, 'Không khóa tài khoản quản trị.');
    db.users[k].banned = !!b.banned;
    save();
    return send(res, 200, { ok: true });
  }

  const adel = p.match(/^\/api\/admin\/community\/([a-f0-9]+)$/);
  if (m === 'DELETE' && adel) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.');
    const i = db.posts.findIndex(x => x.id === adel[1]);
    if (i < 0) return fail(res, 404, 'Không tìm thấy góp ý.');
    db.posts.splice(i, 1);
    save();
    return send(res, 200, { ok: true });
  }

  // ---------- Chat chung ----------
  if (m === 'GET' && p === '/api/chat') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Chưa đăng nhập.');
    return send(res, 200, { messages: db.chat.slice(-100) });
  }

  if (m === 'POST' && p === '/api/chat') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Chưa đăng nhập.');
    if (chatLimited(me)) return fail(res, 429, 'Bạn nhắn quá nhanh, chờ vài giây rồi gửi tiếp.');
    const b = await readBody(req);
    const text = clean(b.text, 300);
    if (!text) return fail(res, 400, 'Tin nhắn đang trống.');
    const item = { id: crypto.randomBytes(6).toString('hex'), author: me, text, t: Date.now() };
    db.chat.push(item);
    if (db.chat.length > 300) db.chat.splice(0, db.chat.length - 300);
    save();
    return send(res, 201, item);
  }

  const cdel = p.match(/^\/api\/admin\/chat\/([a-f0-9]+)$/);
  if (m === 'DELETE' && cdel) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.');
    const i = db.chat.findIndex(x => x.id === cdel[1]);
    if (i < 0) return fail(res, 404, 'Không tìm thấy tin nhắn.');
    db.chat.splice(i, 1);
    save();
    return send(res, 200, { ok: true });
  }

  if (m === 'POST' && p === '/api/visit') {
    if (limited(req, res)) return;
    db.stats = db.stats || { visits: 0 };
    db.stats.visits = (db.stats.visits || 0) + 1;
    save();
    return send(res, 200, { visits: db.stats.visits });
  }

  if (m === 'GET' && p === '/api/stats') {
    return send(res, 200, { visits: (db.stats && db.stats.visits) || 0, users: Object.keys(db.users).length, posts: db.posts.length });
  }

  return fail(res, 404, 'Không có API này.');
}

// ---------- YouTube: tìm video nhạc. Khóa API chỉ nằm trên máy chủ, không gửi xuống trình duyệt ----------
const YT_KEY = process.env.YOUTUBE_API_KEY || '';
const YT_CACHE_MS = 10 * 60 * 1000; // nhớ kết quả 10 phút để tiết kiệm hạn mức YouTube
const ytCache = new Map();

// ---------- Quản trị, sao lưu, chống spam ----------
// ---------- Tài khoản quản trị mặc định ----------
// Mặc định tên là "admin". Muốn đặt tên và mật khẩu riêng, đặt biến ADMIN_USER và ADMIN_PASS trước khi chạy.
// - Không đặt ADMIN_PASS: nếu chưa có tài khoản thì tạo với mật khẩu ngẫu nhiên, in ra màn hình một lần.
// - Có ADMIN_PASS: mật khẩu tài khoản này luôn được đặt theo ADMIN_PASS mỗi lần khởi động.
const ADMIN_USER = key(process.env.ADMIN_USER || 'admin');
const ADMIN_PASS = process.env.ADMIN_PASS || '';
const ADMINS = [...new Set([ADMIN_USER, ...(process.env.ADMIN_USERS || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean)])];
const isAdmin = k => ADMINS.includes(k);

function ensureAdminAccount() {
  if (!USER_RE.test(ADMIN_USER)) {
    console.error(`ADMIN_USER "${ADMIN_USER}" không hợp lệ (3-24 ký tự: chữ, số, dấu _ . -).`);
    return;
  }
  const u = db.users[ADMIN_USER];
  if (!u) {
    const pw = ADMIN_PASS || crypto.randomBytes(9).toString('base64url');
    db.users[ADMIN_USER] = { ...hashPassword(pw), created: Date.now(), profile: {} };
    saveNow();
    console.log(`Đã tạo tài khoản quản trị "${ADMIN_USER}".` +
      (ADMIN_PASS ? '' : ` Mật khẩu: ${pw}  (chỉ hiện một lần, hãy đổi ngay hoặc đặt ADMIN_PASS).`));
  } else if (ADMIN_PASS && !checkPassword(ADMIN_PASS, u)) {
    Object.assign(u, hashPassword(ADMIN_PASS));
    saveNow();
    console.log(`Đã cập nhật mật khẩu tài khoản quản trị "${ADMIN_USER}" theo ADMIN_PASS.`);
  }
}
ensureAdminAccount();
const BACKUP_DIR = path.join(path.dirname(DATA_FILE), 'backups');
function backupNow() {
  try {
    if (!fs.existsSync(DATA_FILE)) return;
    fs.mkdirSync(BACKUP_DIR, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    fs.copyFileSync(DATA_FILE, path.join(BACKUP_DIR, 'data-' + stamp + '.json'));
    const files = fs.readdirSync(BACKUP_DIR).filter(f => f.startsWith('data-') && f.endsWith('.json')).sort();
    files.slice(0, Math.max(0, files.length - 14)).forEach(f => fs.unlinkSync(path.join(BACKUP_DIR, f)));
  } catch (e) {
    console.error('Sao lưu lỗi:', e.message);
  }
}
// Mỗi người chỉ gửi tối đa 5 góp ý trong 10 phút
const postHits = new Map();
// Chat chung: mỗi người gửi tối đa 5 tin trong 10 giây
const chatHits = new Map();
function chatLimited(user) {
  const now = Date.now();
  const list = (chatHits.get(user) || []).filter(t => now - t < 10000);
  if (list.length >= 5) return true;
  list.push(now);
  chatHits.set(user, list);
  return false;
}
function postLimited(user) {
  const now = Date.now();
  const list = (postHits.get(user) || []).filter(t => now - t < 10 * 60000);
  if (list.length >= 5) return true;
  list.push(now);
  postHits.set(user, list);
  return false;
}

// ---------- Phục vụ file tĩnh ----------
function serveFile(req, res, name) {
  const file = path.join(DIR, name);
  fs.stat(file, (err, st) => {
    if (err || !st.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Không tìm thấy trang');
    }
    const type = MIME[path.extname(name)] || 'application/octet-stream';
    const cache = name.endsWith('.html') ? 'no-cache' : 'public, max-age=3600';
    const range = req.headers.range;
    if (range) {
      const r = /bytes=(\d*)-(\d*)/.exec(range);
      if (r) {
        const start = r[1] ? Number(r[1]) : st.size - Number(r[2]);
        const end = r[1] && r[2] ? Number(r[2]) : st.size - 1;
        if (start >= 0 && end < st.size && start <= end) {
          res.writeHead(206, {
            'Content-Type': type,
            'Content-Range': `bytes ${start}-${end}/${st.size}`,
            'Content-Length': end - start + 1,
            'Accept-Ranges': 'bytes',
            'Cache-Control': cache,
          });
          return fs.createReadStream(file, { start, end }).pipe(res);
        }
      }
    }
    res.writeHead(200, {
      'Content-Type': type,
      'Content-Length': st.size,
      'Accept-Ranges': 'bytes',
      'Cache-Control': cache,
    });
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(file).pipe(res);
  });
}

// ---------- Máy chủ ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (url.pathname.startsWith('/api/')) return await handleApi(req, res, url);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    const name = PUBLIC_FILES[url.pathname];
    if (!name) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Không tìm thấy trang');
    }
    return serveFile(req, res, name);
  } catch (e) {
    if (res.headersSent) return;
    if (e.message === 'TOO_LARGE') return fail(res, 413, 'Dữ liệu gửi lên quá lớn.');
    if (e.message === 'BAD_JSON') return fail(res, 400, 'Dữ liệu gửi lên không đúng định dạng.');
    console.error(e);
    return fail(res, 500, 'Lỗi máy chủ.');
  }
});

// Sao lưu data.json khi khởi động và mỗi 24 giờ, giữ 14 bản gần nhất
backupNow();
setInterval(backupNow, 24 * 3600 * 1000).unref();

server.listen(PORT, HOST, () => {
  console.log(`DARKTOOL đang chạy tại http://${HOST}:${PORT}`);
  console.log(`Dữ liệu lưu tại: ${DATA_FILE}`);
});
