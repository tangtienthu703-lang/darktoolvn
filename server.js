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
const PUBLIC_FILES = { '/': 'index.html', '/index.html': 'index.html', '/privacy.html': 'privacy.html', '/music.mp3': 'music.mp3', '/site-config.json': 'site-config.json', '/chuyen-anh-png': 'chuyen-anh-png.html' };
const MIME = { '.html': 'text/html; charset=utf-8', '.mp3': 'audio/mpeg', '.json': 'application/json; charset=utf-8' };
const CATEGORIES = ['tool', 'upgrade', 'ux', 'bug', 'idea'];
const TOKEN_DAYS = 30;
const MAX_BODY = 3 * 1024 * 1024; // 3 MB, đủ cho ảnh bìa đã nén
const USER_RE = /^[A-Za-z0-9_.-]{3,24}$/;
// Đăng nhập Google: cần GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, PUBLIC_URL (ví dụ https://darktoolvn.onrender.com)
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET || '';
const GOOGLE_TOKEN_URL = process.env.GOOGLE_TOKEN_URL || 'https://oauth2.googleapis.com/token';
const GOOGLE_USERINFO_URL = process.env.GOOGLE_USERINFO_URL || 'https://openidconnect.googleapis.com/v1/userinfo';
const oauthStates = new Map(); // state -> hạn dùng (chống giả mạo, dùng một lần)
// Đăng nhập Discord: cần DISCORD_CLIENT_ID và DISCORD_CLIENT_SECRET. Địa chỉ callback lấy từ PUBLIC_URL như Google.
const DISCORD_CLIENT_ID = process.env.DISCORD_CLIENT_ID || '';
const DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET || '';
const dStates = new Map(); // state đăng nhập Discord -> hạn dùng
// Đăng nhập Facebook: cần FB_APP_ID và FB_APP_SECRET. Địa chỉ callback lấy từ PUBLIC_URL như Google.
const FB_APP_ID = process.env.FB_APP_ID || '';
const FB_APP_SECRET = process.env.FB_APP_SECRET || '';
const FB_GRAPH = 'https://graph.facebook.com/v25.0';
const fStates = new Map(); // state đăng nhập Facebook -> hạn dùng
// Đăng nhập GitHub và Telegram. Địa chỉ callback giống Discord (DISCORD_PUBLIC_URL, nếu không có thì PUBLIC_URL).
const GITHUB_CLIENT_ID = process.env.GITHUB_CLIENT_ID || '';
const GITHUB_CLIENT_SECRET = process.env.GITHUB_CLIENT_SECRET || '';
const TELEGRAM_CLIENT_ID = process.env.TELEGRAM_CLIENT_ID || '';
const TELEGRAM_CLIENT_SECRET = process.env.TELEGRAM_CLIENT_SECRET || '';
const xStates = new Map(); // state -> { provider, verifier, exp }
// Discord dùng địa chỉ riêng (DISCORD_PUBLIC_URL) để không ảnh hưởng Google và Facebook.
function discordBase(req) {
  return (process.env.DISCORD_PUBLIC_URL || '').replace(/\/$/, '') || googleBase(req);
}
// state đuôi .r = bấm từ tab Đăng ký, chỉ khi đó mới được tạo tài khoản mới
const newState = url => crypto.randomBytes(16).toString('hex') + (url.searchParams.get('mode') === 'reg' ? '.r' : '');
const mustRegister = label => 'Tài khoản ' + label + ' này chưa đăng ký. Hãy chọn tab Đăng ký rồi bấm "Đăng ký bằng ' + label + '".';
function googleBase(req) {
  if (process.env.PUBLIC_URL) return process.env.PUBLIC_URL.replace(/\/$/, '');
  const proto = String(req.headers['x-forwarded-proto'] || 'http').split(',')[0].trim();
  return proto + '://' + req.headers.host;
}
// Tên đăng nhập lấy từ email, nếu trùng thì thêm 4 ký tự ngẫu nhiên
function googleUsername(email) {
  let base = String(email).split('@')[0].toLowerCase().replace(/[^a-z0-9_.-]/g, '').slice(0, 19);
  if (base.length < 3) base = ('user' + base).slice(0, 19);
  let name = base;
  while (db.users[key(name)]) name = base + crypto.randomBytes(2).toString('hex');
  return key(name);
}

// ---------- Email xác nhận ----------
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const VERIFY_HOURS = 24;
const MAIL_FROM = process.env.MAIL_FROM || '';
const RESEND_API_KEY = process.env.RESEND_API_KEY || '';
const DEV_MAIL_FILE = process.env.DEV_MAIL_FILE || '';
const sha256 = s => crypto.createHash('sha256').update(String(s)).digest('hex');

// ---------- Cloudflare Turnstile: xác minh người thật khi đăng ký, thay cho email xác nhận ----------
const TURNSTILE_SITE_KEY = process.env.TURNSTILE_SITE_KEY || '';
const TURNSTILE_SECRET = process.env.TURNSTILE_SECRET || '';
const TURNSTILE_VERIFY_URL = process.env.TURNSTILE_VERIFY_URL || 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
async function verifyTurnstile(token, req) {
  if (typeof token !== 'string' || !token || token.length > 2048) return false;
  const ip = String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  try {
    const r = await fetch(TURNSTILE_VERIFY_URL, { method: 'POST', body: new URLSearchParams({ secret: TURNSTILE_SECRET, response: token, remoteip: ip }) });
    const d = await r.json();
    return !!d.success;
  } catch (e) {
    console.error('Lỗi xác minh Turnstile:', e.message);
    return false;
  }
}
const newVerifyToken = () => crypto.randomBytes(32).toString('base64url');
function findByEmail(email) {
  return Object.keys(db.users).find(k => db.users[k].email === email);
}
const BREVO_API_KEY = process.env.BREVO_API_KEY || '';
const BREVO_API_URL = process.env.BREVO_API_URL || 'https://api.brevo.com/v3/smtp/email';
// "DarkTool <a@b.com>" -> { name: 'DarkTool', email: 'a@b.com' }
function parseSender(from) {
  const m = /^\s*(.*?)\s*<([^>]+)>\s*$/.exec(from || '');
  return m ? { name: m[1] || 'DarkTool', email: m[2].trim() } : { name: 'DarkTool', email: String(from || '').trim() };
}
async function sendMail(to, subject, html) {
  if (BREVO_API_KEY && MAIL_FROM) {
    const r = await fetch(BREVO_API_URL, {
      method: 'POST',
      headers: { 'api-key': BREVO_API_KEY, 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ sender: parseSender(MAIL_FROM), to: [{ email: to }], subject, htmlContent: html }),
    });
    if (!r.ok) {
      const j = await r.json().catch(() => ({}));
      throw new Error('Không gửi được email xác nhận (Brevo mã ' + r.status + (j.message ? ': ' + j.message : '') + ').');
    }
    return;
  }
  if (RESEND_API_KEY && MAIL_FROM) {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + RESEND_API_KEY, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: MAIL_FROM, to: [to], subject, html }),
    });
    if (!r.ok) {
      const j = await r.json().catch(() => ({}));
      throw new Error('Không gửi được email (Resend mã ' + r.status + (j.message ? ': ' + j.message : '') + ').');
    }
    return;
  }
  if (DEV_MAIL_FILE) {
    fs.appendFileSync(DEV_MAIL_FILE, JSON.stringify({ to, subject, html, at: Date.now() }) + '\n');
    return;
  }
  throw new Error('Máy chủ chưa cấu hình gửi email (RESEND_API_KEY và MAIL_FROM).');
}

// ---------- Sản phẩm đối tác (hiện ở mục Cộng đồng) ----------
// PARTNER_API_URL: địa chỉ API của đối tác (trả về JSON dạng { data: [...] }). Nếu chưa đặt hoặc lỗi thì dùng dữ liệu mẫu bên dưới.
// PARTNER_BUY_URL: trang mua hàng của đối tác (https), dùng cho nút "Mua ngay".
const PARTNER_API_URL = process.env.PARTNER_API_URL || '';
const PARTNER_BUY_URL = /^https:\/\/[^\s]{3,300}$/i.test(process.env.PARTNER_BUY_URL || '') ? process.env.PARTNER_BUY_URL : 'https://botocit.com/shop?type=darktool';
const PARTNER_SNAPSHOT = [
 {
  "id": "8",
  "name": "Tài khoản Muse AI | Có Sẵn 1 Tỷ Token | Reg Gmail Bao Trâu | Bảo hành 72H",
  "category": "Tài khoản Muse AI | Tạo Bằng Gmail",
  "price": 6400,
  "stock": 0,
  "description": "Mail Domain | Pass | NO 2FA | Bảo Hành 72 Giờ\r\nBảo Hành 1 đổi 1 trong 72 tiếng nếu account Login bị Banned\r\nKhông Giao GMAIL |  Get Code login tại https://scuniversity.us | Đã sử dụng Redeem a code\r\nTài khoản chưa dính IP Việt Nam | Xem video hướng dẫn login https://t.me/cloneus/11",
  "min": 1,
  "max": 1000000,
  "originalPrice": 8000,
  "discountPercent": 20
 },
 {
  "id": "16",
  "name": "Tài khoản Muse AI | Có Sẵn 30 Tỷ Token | Reg Gmail Bao Trâu | Token được buff từ acc tạo bằng Gmail",
  "category": "Tài khoản Muse AI | Tạo Bằng Gmail",
  "price": 115200,
  "stock": 0,
  "description": "Mail Domain | Pass | NO 2FA | Bảo Hành 1 Tuần\r\nBảo Hành 1 đổi 1 trong 168 tiếng nếu account Login bị Banned \r\nBảo hành 12H nếu bị chặn tạo video 1-1\r\nKhông Giao GMAIL |  Get Code login tại https://scuniversity.us | Đã sử dụng Redeem a code\r\nTài khoản chưa dính IP Việt Nam | Xem video hướng dẫn login https://t.me/cloneus/11",
  "min": 1,
  "max": 1000000,
  "originalPrice": 144000,
  "discountPercent": 20
 },
 {
  "id": "21",
  "name": "Tài khoản Muse AI | Có Sẵn 1 Tỷ Token | Reg Gmail Có Cookies | Bảo hành 48H",
  "category": "Tài khoản Muse AI | Tạo Bằng Gmail",
  "price": 5600,
  "stock": 32,
  "description": "Mail Domain | Cookies| NO 2FA | Bảo Hành 48 Giờ\r\nBảo Hành 1 đổi 1 trong 48 tiếng nếu account Login bị Banned\r\nKhông Giao GMAIL |  Get Code login tại https://scuniversity.us | Đã sử dụng Redeem a code\r\nTài khoản chưa dính IP Việt Nam | Xem video hướng dẫn login https://t.me/cloneus/11",
  "min": 1,
  "max": 1000000,
  "originalPrice": 7000,
  "discountPercent": 20
 },
 {
  "id": "10",
  "name": "Tài khoản Muse AI | Có Sẵn 1 Tỷ Token",
  "category": "Tài khoản Muse AI | Tạo bằng Gmail | Bảo hành Ngắn",
  "price": 3200,
  "stock": 56,
  "description": "Mail | Cookie | NO 2FA | Bảo Hành 2h\r\nBảo Hành 1 đổi 1 trong 2 tiếng đầu nếu account Login bị Banned hoặc Chặn Tạo Video\r\nGet Code login tại scuniversity.us | Đã sử dụng Redeem a code\r\nTài khoản chưa dính IP Việt Nam | Xem video hướng dẫn login https://t.me/cloneus/11",
  "min": 1,
  "max": 1000000,
  "originalPrice": 4000,
  "discountPercent": 20
 },
 {
  "id": "13",
  "name": "Tài Khoản Muse AI | Zin Full | Còn 1 Lượt Buff 1 Tỷ Token Cho Người Khác",
  "category": "Tài khoản Muse AI | Tạo bằng Gmail | Bảo hành Ngắn",
  "price": 4000,
  "stock": 42,
  "description": "Định Dạng: Mail | Cookie | NO 2FA | Bảo Hành 12H | Hàng còn lượt Buff 1 Tỷ Token\r\nBảo Hành 1 đổi 1 trong 12 tiếng đầu nếu account Login bị Banned hoặc Chặn Tạo Video\r\nHàng reg IP US|CA\r\nVUI LÒNG SỬ DỤNG Redeem code trong 24H nhé. | Chưa sử dụng Redeem a code ( Còn 1 lượt buff 1 tỷ token )\r\nXem video hướng dẫn  https://t.me/cloneus/51",
  "min": 1,
  "max": 1000000,
  "originalPrice": 5000,
  "discountPercent": 20
 },
 {
  "id": "23",
  "name": "Tài khoản Muse AI | Có Sẵn 3 Tỷ Token | Reg Gmail Có Cookies",
  "category": "Tài khoản Muse AI | Tạo bằng Gmail | Bảo hành Ngắn",
  "price": 5600,
  "stock": 89,
  "description": "Mail Domain | Cookies| NO 2FA | Bảo Hành 24 Giờ\r\nBảo Hành 1 đổi 1 trong 24 tiếng nếu account Login bị Banned\r\nKhông Giao GMAIL |  Get Code login tại https://scuniversity.us | Đã sử dụng Redeem a code\r\nTài khoản chưa dính IP Việt Nam | Xem video hướng dẫn login https://t.me/cloneus/11",
  "min": 1,
  "max": 1000000,
  "originalPrice": 7000,
  "discountPercent": 20
 },
 {
  "id": "22",
  "name": "Proxy IP Canada Live 1-6 Tiếng | Dùng Reg Muse Vượt Xác Minh",
  "category": "PROXY Dân cư Socks5 LIVE 1-6 Tiếng",
  "price": 4000,
  "stock": 49,
  "description": "Định dạng Proxy: HOST:PORT:USER:PASS\r\nHoạt động Http | Socks5",
  "min": 1,
  "max": 1000000,
  "originalPrice": 5000,
  "discountPercent": 20
 }
];
let partnerCache = { at: 0, items: null };
// Bỏ các câu "Xem video hướng dẫn ..." (kèm link t.me của đối tác) khỏi mô tả, và bỏ dòng trống
function cleanPartnerDesc(d) {
  return String(d ?? '').replace(/\r\n?/g, '\n').split('\n')
    .map(l => l.replace(/\s*(?:\|\s*)?Xem video hướng dẫn\b.*$/i, '').replace(/\s*https?:\/\/t\.me\/cloneus\S*/gi, '').trim())
    .filter(Boolean).join('\n').slice(0, 1500);
}
function normPartner(list) {
  return (Array.isArray(list) ? list : []).slice(0, 100).map(x => {
    x = x || {};
    const num = (v, max) => Math.min(max, Math.max(0, Number(v) || 0));
    return {
      id: clean(x.id, 40), name: clean(x.name, 200), category: clean(x.category, 120),
      price: num(x.price, 1e12), originalPrice: num(x.originalPrice, 1e12), discountPercent: num(x.discountPercent, 100),
      stock: Math.floor(num(x.stock, 1e9)), min: Math.floor(num(x.min, 1e9)), max: Math.floor(num(x.max, 1e9)),
      description: cleanPartnerDesc(x.description),
    };
  }).filter(x => x.id && x.name);
}
async function getPartnerProducts() {
  const now = Date.now();
  if (PARTNER_API_URL) {
    if (partnerCache.items && now - partnerCache.at < 60000) return { items: partnerCache.items, live: true };
    try {
      const r = await fetch(PARTNER_API_URL, { signal: AbortSignal.timeout(8000), headers: { Accept: 'application/json' } });
      if (!r.ok) throw new Error('mã ' + r.status);
      const j = await r.json();
      const items = normPartner(Array.isArray(j) ? j : j.data);
      if (!items.length) throw new Error('danh sách trống');
      partnerCache = { at: now, items };
      return { items, live: true };
    } catch (e) {
      console.error('Lỗi tải sản phẩm đối tác:', e.message);
      if (partnerCache.items) return { items: partnerCache.items, live: false };
    }
  }
  return { items: normPartner(PARTNER_SNAPSHOT), live: false };
}

function verifyMailHTML(link) {
  return '<p>Chào bạn,</p><p>Bấm nút bên dưới để xác nhận email và kích hoạt tài khoản DarkTool. Link có hiệu lực trong ' + VERIFY_HOURS + ' giờ.</p>'
    + '<p><a href="' + link + '" style="display:inline-block;padding:10px 16px;background:#3d6bff;color:#fff;border-radius:8px;text-decoration:none">Xác nhận email</a></p>'
    + '<p>Nếu bạn không đăng ký DarkTool, hãy bỏ qua thư này.</p>';
}
// ---------- Quên mật khẩu ----------
const RESET_MINUTES = 60;
function resetMailHTML(link) {
  return '<p>Chào bạn,</p><p>Chúng tôi nhận được yêu cầu đặt lại mật khẩu cho tài khoản DarkTool của bạn. Bấm nút bên dưới để tạo mật khẩu mới. Link có hiệu lực trong ' + RESET_MINUTES + ' phút và chỉ dùng được một lần.</p>'
    + '<p><a href="' + link + '" style="display:inline-block;padding:10px 16px;background:#3d6bff;color:#fff;border-radius:8px;text-decoration:none">Đặt lại mật khẩu</a></p>'
    + '<p>Nếu bạn không yêu cầu, hãy bỏ qua thư này, mật khẩu của bạn vẫn được giữ nguyên.</p>';
}
function findByReset(token) {
  const h = sha256(token);
  return Object.keys(db.users).find(k => db.users[k].reset && db.users[k].reset.hash === h);
}
function verifyLink(req, token) {
  return googleBase(req) + '/api/auth/verify?token=' + encodeURIComponent(token);
}

// Gán email cho tài khoản cũ (chỉ có tên đăng nhập) qua biến LEGACY_EMAILS="ten=email,ten2=email2".
// Chỉ áp dụng cho tài khoản chưa có email, giữ nguyên mật khẩu cũ. Trả về true nếu có thay đổi.
function applyLegacyEmails() {
  let changed = false;
  for (const pair of (process.env.LEGACY_EMAILS || '').split(',')) {
    const [name, email] = pair.split('=').map(x => (x || '').trim().toLowerCase());
    if (!name || !EMAIL_RE.test(email || '')) continue;
    const u = db.users[name];
    if (!u || u.email || findByEmail(email)) continue;
    u.email = email; u.verified = true; changed = true;
    console.log('Đã gán email cho tài khoản cũ: ' + name);
  }
  return changed;
}

// ---------- Lưu dữ liệu (MongoDB Atlas + Backup file cục bộ) ----------
require('dotenv').config();
const mongoose = require('mongoose');

const MONGO_URI = process.env.MONGO_URI || '';
const appDataSchema = new mongoose.Schema({
  _id: String,
  content: { type: mongoose.Schema.Types.Mixed, default: {} }
});
const AppData = mongoose.model('AppData', appDataSchema);

let db = { users: {}, posts: [], secret: '' };
let dbReady = false;

function initDefaults() {
  if (!db.secret) db.secret = crypto.randomBytes(32).toString('hex');
  db.users = db.users || {};
  db.posts = db.posts || [];
  db.launch = db.launch || { items: [], tx: [] };
  db.launch.comments = db.launch.comments || [];
  db.chat = db.chat || [];
  db.shop = db.shop || {};
  db.shop.owned = db.shop.owned || {};
  db.roles = db.roles || [];
  db.badges = db.badges || [];
  db.tickets = db.tickets || [];
  // Shop DT đổi sang bộ viền ảnh mới: hoàn xu cho viền cũ đã mua rồi gỡ khỏi tài khoản (chỉ chạy một lần)
  if (!db.shop.v2) {
    const KEEP = ['chicken_nugget', 'i_love_repo', 'heartbloom', 'disxcore_headset', 'moomoo_hood', 'trick_pumpkin', 'dog_3', 'hood_crimson', 'trick_skull', 'rose_bearer_pink', 'saw', 'powered_by_shimmer', 'the_hexcore', 'koi_pond', 'lovestruck', 'dragons_smile', 'the_anomaly', 'black_mana', 'santa_cat_ears', 'inzoi_psycat'];
    const OLD_XU = { red: 20, blue: 20, dash: 25, pixel: 30, dotted: 35, blink: 40, neon: 50, rainbow: 60, gold: 70, snow: 80, fire: 90, orbit: 100, aurora: 120, ice: 130, bolt: 140, hearts: 150, galaxy: 160, halo: 170, cat: 180, crown: 200, wings: 250, plasma: 300, dragon: 400, legend: 500 };
    for (const u of Object.keys(db.shop.owned)) {
      const list = db.shop.owned[u] || [];
      if (db.users[u]) {
        list.filter(id => !KEEP.includes(id)).forEach(id => { if (OLD_XU[id]) xuAdd(u, OLD_XU[id], 'Hoàn xu: viền cũ đã gỡ khỏi Shop DT'); });
        if (!KEEP.includes(db.users[u].deco)) db.users[u].deco = '';
      }
      db.shop.owned[u] = list.filter(id => KEEP.includes(id));
    }
    db.shop.v2 = true;
    setTimeout(save, 0);
  }
  // MongoDB tự xóa các đối tượng rỗng khi lưu, nên phải dựng lại cấu trúc ví mỗi lần nạp dữ liệu
  db.xu = db.xu || {};
  db.xu.orders = db.xu.orders || [];
  db.xu.wallets = db.xu.wallets || {};
  db.xu.gifts = db.xu.gifts || {};
  db.xu.gifts.used = db.xu.gifts.used || {};
  db.xu.gifts.count = db.xu.gifts.count || {};
  if (applyLegacyEmails()) setTimeout(save, 0);
}

if (fs.existsSync(DATA_FILE)) {
  try {
    db = { ...db, ...JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) };
  } catch (e) {
    console.error('Lỗi đọc data.json cục bộ:', e.message);
  }
}
initDefaults();

if (MONGO_URI) {
  mongoose.connect(MONGO_URI)
    .then(async () => {
      console.log('Đã kết nối MongoDB Atlas thành công!');
      const doc = await AppData.findById('main_data');
      if (doc && doc.content) {
        db = { ...db, ...doc.content };
        initDefaults();
        console.log('Đã khôi phục dữ liệu user từ MongoDB!');
      } else {
        await AppData.create({ _id: 'main_data', content: db });
        console.log('Đã khởi tạo dữ liệu lần đầu lên MongoDB!');
      }
      dbReady = true;
    })
    .catch(err => console.error('Lỗi kết nối MongoDB:', err));
} else {
  console.warn('Chưa có MONGO_URI, dữ liệu chỉ lưu tạm trên file cục bộ.');
  dbReady = true;
}

let isSaving = false;
let needSaveAgain = false;

async function saveNow() {
  try {
    const tmp = DATA_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db));
    fs.renameSync(tmp, DATA_FILE);
  } catch (e) {}

  if (!MONGO_URI || !dbReady) return;
  if (isSaving) {
    needSaveAgain = true;
    return;
  }
  isSaving = true;
  try {
    await AppData.findByIdAndUpdate(
      'main_data',
      { content: db },
      { upsert: true }
    );
  } catch (err) {
    console.error('Lỗi lưu dữ liệu lên MongoDB:', err.message);
  } finally {
    isSaving = false;
    if (needSaveAgain) {
      needSaveAgain = false;
      saveNow();
    }
  }
}

let saveTimer = null;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(saveNow, 300);
}

['SIGINT', 'SIGTERM', 'SIGHUP'].forEach(sig => process.on(sig, async () => {
  await saveNow();
  process.exit(0);
}));
// ---------- Mật khẩu và phiên đăng nhập ----------
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { salt, hash: crypto.scryptSync(pw, salt, 64).toString('hex') };
}
function checkPassword(pw, user) {
  if (!user || !user.salt || !user.hash) return false; // tài khoản Google không có mật khẩu
  const h = crypto.scryptSync(pw, user.salt, 64);
  const ref = Buffer.from(user.hash, 'hex');
  return ref.length === h.length && crypto.timingSafeEqual(h, ref);
}
function makeToken(username) {
  const body = Buffer.from(JSON.stringify({ u: username, iat: Date.now(), exp: Date.now() + TOKEN_DAYS * 864e5 })).toString('base64url');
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
    if (db.users[p.u].pwAt && (p.iat || 0) < db.users[p.u].pwAt) return null; // phiên cũ bị hủy sau khi đặt lại mật khẩu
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
const statDay = ts => new Date(ts + 7 * 3600e3).toISOString().slice(0, 10); // ngày theo giờ Việt Nam  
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

function readBody(req, max = MAX_BODY) {
  return new Promise((ok, err) => {
    let size = 0;
    const chunks = [];
    req.on('data', c => {
      size += c.length;
      if (size > max) { err(new Error('TOO_LARGE')); req.destroy(); }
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
const hits = new Map();
function limited(req, res) {
  const ip = clientIP(req), now = Date.now();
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
    verified: isAdmin(k),
    name: pr.name || k,
    bio: pr.bio || '',
    web: pr.web || '',
    avatar: pr.avatar || '',
    cover: pr.cover || '',
    deco: u.deco || '',
    avatarV: pr.avatar ? (u.avatarV || 1) : 0,
    roles: userRoles(k),
    perms: userPerms(k),
    nitro: nitroActive(k),
    bannerFx: nitroActive(k) ? (pr.bannerFx || '') : '',
    accent: nitroActive(k) ? (pr.accent || '') : '',
    created: u.created,
    posts: posts.length,
    votes: posts.reduce((n, p) => n + p.votes.length, 0),
  };
}

// ---------- Giftcode: đọc từ site-config.json (do Website Control xuất), cộng xu thẳng vào ví ----------
const SITE_CONFIG_FILE = path.join(__dirname, 'site-config.json');
function loadGifts() {
  try {
    const c = JSON.parse(fs.readFileSync(SITE_CONFIG_FILE, 'utf8').replace(/^\uFEFF/, ''));
    return Array.isArray(c.gifts) ? c.gifts : [];
  } catch (e) { return []; }
}
const giftFails = new Map(); // người dùng -> các lần nhập sai trong 60 giây
function giftBlocked(u) {
  const now = Date.now(), l = (giftFails.get(u) || []).filter(t => now - t < 60000);
  giftFails.set(u, l);
  return l.length >= 8;
}
function giftFailed(u) { const l = giftFails.get(u) || []; l.push(Date.now()); giftFails.set(u, l); }

// ---------- Shop DT: viền ảnh đại diện kiểu Discord, mua bằng xu (đẹp hơn thì giá cao hơn, tối thiểu 20 xu) ----------
const DECOS = [
  { id: 'chicken_nugget', name: 'Vòng chiên giòn', xu: 20 },
  { id: 'i_love_repo', name: 'Băng đô mắt lồi', xu: 25 },
  { id: 'heartbloom', name: 'Trái tim hồng', xu: 30 },
  { id: 'disxcore_headset', name: 'Tai nghe robot', xu: 35 },
  { id: 'moomoo_hood', name: 'Bò sữa đeo chuông', xu: 40 },
  { id: 'trick_pumpkin', name: 'Bí ngô Halloween', xu: 45 },
  { id: 'dog_3', name: 'Đôi chó dễ thương', xu: 50 },
  { id: 'hood_crimson', name: 'Mũ choàng đỏ', xu: 60 },
  { id: 'trick_skull', name: 'Vòng đầu lâu xanh', xu: 70 },
  { id: 'rose_bearer_pink', name: 'Gấu hồng ôm hoa', xu: 80 },
  { id: 'saw', name: 'Lưỡi cưa tím', xu: 90 },
  { id: 'powered_by_shimmer', name: 'Lấp lánh xanh lá', xu: 100 },
  { id: 'the_hexcore', name: 'Vòng gỗ phát sáng', xu: 110 },
  { id: 'koi_pond', name: 'Hồ cá koi', xu: 120 },
  { id: 'lovestruck', name: 'Tình yêu sét đánh', xu: 130 },
  { id: 'dragons_smile', name: 'Nụ cười rồng', xu: 140 },
  { id: 'the_anomaly', name: 'Vòng rune xanh', xu: 150 },
  { id: 'black_mana', name: 'Đá mana tím', xu: 160 },
  { id: 'santa_cat_ears', name: 'Tai mèo Noel', xu: 180 },
  { id: 'inzoi_psycat', name: 'Mèo xiêm và bướm', xu: 200 },
];
const decoOf = u => (db.users[u] && db.users[u].deco) || '';
// Phiên bản ảnh đại diện (0 = chưa có ảnh): dùng làm ?v= để trình duyệt tải lại đúng khi đổi ảnh
const avVOf = u => (db.users[u] && db.users[u].profile && db.users[u].profile.avatar) ? (db.users[u].avatarV || 1) : 0;
// Vai trò: tên, màu và biểu tượng do quản trị viên tạo, gắn lên thành viên
const roleList = () => db.roles || (db.roles = []);
// Quyền của vai trò: quyền kiểm duyệt; quản trị viên luôn có đủ quyền
const PERMS = { chat: 'Xóa tin nhắn chat', comments: 'Xóa bình luận dưới tool' };
const permsOf = v => (Array.isArray(v) ? v.filter(x => Object.prototype.hasOwnProperty.call(PERMS, x)) : []);
function userPerms(u) {
  const ids = (db.users[u] && db.users[u].roles) || [];
  return [...new Set(roleList().filter(r => ids.includes(r.id)).flatMap(r => r.perms || []))];
}
const canMod = (u, perm) => !!u && (isAdmin(u) || userPerms(u).includes(perm));
// Ticket hỗ trợ: người dùng gửi và trao đổi với quản trị viên; mỗi ticket có trạng thái open (chờ xử lý), pending (chờ người dùng), closed (đã đóng)
const ticketList = () => db.tickets || (db.tickets = []);
const TK_CATS = ['account', 'payment', 'bug', 'tool', 'other'];
const TK_STATUS = ['open', 'pending', 'closed'];
const ticketHits = new Map();
const ticketOut = (t, adm, full) => ({
  id: t.id, subject: t.subject, category: t.category, status: t.status, owner: t.owner, created: t.created, updated: t.updated,
  count: t.msgs.length, unread: adm ? !!t.aa : !!t.ua,
  ...(full ? { msgs: t.msgs.map(x => ({ admin: !!x.admin, by: x.by, text: x.text, t: x.t })) } : {}),
});
// Huy hiệu: do quản trị viên tạo (tên, biểu tượng, màu, mô tả) rồi gắn lên thành viên; hiện cạnh tên giống vai trò
const badgeList = () => db.badges || (db.badges = []);
function userRoles(u) {
  const ids = (db.users[u] && db.users[u].roles) || [];
  const bids = (db.users[u] && db.users[u].badges) || [];
  const roles = roleList().filter(r => ids.includes(r.id)).map(r => ({ id: r.id, name: r.name, color: r.color, icon: r.icon }));
  const badges = badgeList().filter(b => bids.includes(b.id)).map(b => ({ id: b.id, name: b.name, color: b.color, icon: b.icon, badge: true }));
  return roles.concat(badges);
}
const shopOwned = u => db.shop.owned[u] || (db.shop.owned[u] = []);
// Danh mục Shop DT lưu trong database để quản trị viên sửa được; lần đầu lấy từ danh sách mặc định
const shopCatalog = () => db.shop.catalog || (db.shop.catalog = DECOS.map(d => ({ id: d.id, name: d.name, xu: d.xu })));
// Nitro Booster: gói thời hạn, mặc định 300 xu / 30 ngày
const nitroCfg = () => db.shop.nitro || (db.shop.nitro = { xu: 300, days: 30 });
const nitroActive = u => !!(db.users[u] && (db.users[u].nitroUntil || 0) > Date.now());
// Gói Nitro: mỗi gói có bậc (1 = gói 1 tháng, 2 = gói 3 tháng, 3 = gói 12 tháng); bậc càng cao mở càng nhiều khung chat và kiểu chữ
const NITRO_TIER_NAME = { 1: '1 tháng', 2: '3 tháng', 3: '12 tháng' };
const nitroPlans = () => db.shop.nitroPlans || [
  { id: 'n1', name: 'Nitro 1 tháng', days: nitroCfg().days, xu: nitroCfg().xu, tier: 1 },
  { id: 'n3', name: 'Nitro 3 tháng', days: 90, xu: 800, tier: 2 },
  { id: 'n12', name: 'Nitro 12 tháng', days: 365, xu: 2800, tier: 3 },
];
// Khung chat và kiểu chữ: [id, tên, bậc tối thiểu]
const CHAT_FRAMES = [
  ['cf-neon', 'Neon xanh', 1], ['cf-dash', 'Viền đứt', 1], ['cf-gold', 'Viền vàng', 1],
  ['cf-glass', 'Kính mờ', 2], ['cf-aurora', 'Cực quang', 2], ['cf-pixel', 'Pixel', 2],
  ['cf-fire', 'Lửa', 3], ['cf-galaxy', 'Thiên hà', 3], ['cf-rainbow', 'Cầu vồng', 3],
];
const CHAT_TEXTS = [
  ['ct-grad', 'Chữ chuyển màu', 1], ['ct-serif', 'Serif nghiêng', 1], ['ct-glow', 'Chữ phát sáng', 1],
  ['ct-shine', 'Chữ lấp lánh', 2], ['ct-mono', 'Mono đậm', 2], ['ct-outline', 'Chữ viền', 2],
  ['ct-impact', 'Đậm mạnh', 3], ['ct-fire', 'Chữ lửa', 3], ['ct-rainbow', 'Cầu vồng chữ', 3],
];
const nitroTierOf = u => (nitroActive(u) ? (db.users[u].nitroTier || 1) : 0);
// Mục người dùng đã chọn; chỉ có hiệu lực khi Nitro còn hạn và đủ bậc
const chatStyleOf = (u, kind) => {
  const id = ((db.users[u] && db.users[u].chatStyle) || {})[kind];
  if (!id || !nitroActive(u)) return '';
  const it = (kind === 'frame' ? CHAT_FRAMES : CHAT_TEXTS).find(x => x[0] === id);
  return it && it[2] <= nitroTierOf(u) ? id : '';
};
const nitroInfo = u => ({
  xu: nitroCfg().xu, days: nitroCfg().days, active: nitroActive(u), until: (db.users[u] && db.users[u].nitroUntil) || 0,
  tier: nitroTierOf(u), plans: nitroPlans(),
  frames: CHAT_FRAMES.map(([id, name, tier]) => ({ id, name, tier })),
  texts: CHAT_TEXTS.map(([id, name, tier]) => ({ id, name, tier })),
  chat: { frame: chatStyleOf(u, 'frame'), text: chatStyleOf(u, 'text') },
});
function shopState(me) {
  const owned = shopOwned(me), cur = decoOf(me);
  return { items: shopCatalog().map(d => ({ id: d.id, name: d.name, xu: d.xu, owned: owned.includes(d.id), equipped: cur === d.id })), balance: xuBalance(me), equipped: cur, nitro: nitroInfo(me) };
}

// ---------- API ----------
// Phòng nghe nhạc: chỉ admin tạo phòng; ai đăng nhập cũng phát được nhạc; chat cần đăng nhập, giữ 50 tin gần nhất, mỗi người cách nhau 2 giây.
const ROOM_CHAT_MAX = 50, ROOM_CHAT_GAP = 2000;
const roomClients = new Map();
const roomLastChat = new Map();
db.rooms = db.rooms || {};
const roomNow = r => (r.playing ? r.pos + (Date.now() - r.at) / 1000 : r.pos);
const roomListeners = id => (roomClients.get(id) || new Set()).size;

// ---------- Voice chat trong phòng nghe ----------
// Âm thanh đi thẳng giữa các trình duyệt (WebRTC, mỗi người nối với từng người khác), máy chủ chỉ chuyển tin báo hiệu (SDP) nên không tốn băng thông âm thanh.
// Vì nối đủ cặp nên giới hạn VOICE_MAX người cùng bật mic trong một phòng.
// Mạng chặn kết nối trực tiếp (4G, wifi công ty) cần máy chủ TURN: đặt VOICE_TURN_URLS (cách nhau bằng dấu phẩy), VOICE_TURN_USER, VOICE_TURN_PASS.
const VOICE_MAX = 8;
const VOICE_STUN = (process.env.VOICE_STUN_URLS || 'stun:stun.l.google.com:19302,stun:stun1.l.google.com:19302').split(',').map(x => x.trim()).filter(Boolean);
const VOICE_TURN = (process.env.VOICE_TURN_URLS || '').split(',').map(x => x.trim()).filter(Boolean);
const roomVoice = new Map();    // id phòng -> Map(tên -> { res, muted })
const voiceTickets = new Map(); // vé dùng một lần để mở kênh báo hiệu (EventSource không gửi được header đăng nhập)
const voiceHits = new Map();
const voiceMembers = id => roomVoice.get(id) || new Map();
const micCount = mem => [...mem.values()].filter(v => !v.watch).length;
const watchCount = mem => [...mem.values()].filter(v => v.watch).length;
const voiceList = id => [...voiceMembers(id)].filter(([, v]) => !v.watch).map(([u, v]) => ({ u, m: !!v.muted }));
function voiceSend(id, to, msg) {
  const mem = roomVoice.get(id);
  if (!mem) return;
  const data = 'data: ' + JSON.stringify(msg) + '\n\n';
  for (const [u, v] of mem) if (to == null || u === to) { try { v.res.write(data); } catch (e) { /* kết nối đã đóng */ } }
}
function voiceIce() {
  const iceServers = [];
  if (VOICE_STUN.length) iceServers.push({ urls: VOICE_STUN });
  if (VOICE_TURN.length) iceServers.push({ urls: VOICE_TURN, username: process.env.VOICE_TURN_USER || '', credential: process.env.VOICE_TURN_PASS || '' });
  return iceServers;
}

// ---------- Danh sách người trong phòng (presence) ----------
// Người đăng nhập gửi heartbeat khi mở phòng; quá PRESENCE_TTL không gửi nữa thì coi như đã rời phòng.
const PRESENCE_TTL = 45000;
const VOICE_WATCH_MAX = Number(process.env.VOICE_WATCH_MAX) > 0 ? Number(process.env.VOICE_WATCH_MAX) : 10; // người chỉ xem (không mic) tối đa mỗi phòng
const roomPresence = new Map(); // id phòng -> Map(tên -> lần heartbeat cuối)
const presenceHits = new Map();
function roomPeople(id) {
  const mem = roomPresence.get(id);
  if (!mem) return [];
  const now = Date.now(), voice = voiceMembers(id), out = [];
  for (const [u, t] of mem) {
    if (now - t >= PRESENCE_TTL) continue;
    const v = voice.get(u);
    out.push({ u, voice: !!v && !v.watch, m: !!(v && v.muted), watch: !!(v && v.watch) });
  }
  return out;
}
function presenceSweep() {
  const now = Date.now();
  for (const [id, mem] of roomPresence) {
    let changed = false;
    for (const [u, t] of mem) if (now - t >= PRESENCE_TTL) { mem.delete(u); changed = true; }
    if (!mem.size) roomPresence.delete(id);
    if (changed) roomPush(id);
  }
}
setInterval(presenceSweep, 15000).unref();

// ---------- Phòng nghe: mật khẩu, sức chứa, giao diện, ảnh và voice ----------
const ROOM_THEMES = ['gold', 'ocean', 'rose', 'emerald', 'violet', 'crimson'];
const ROOM_CAP_MIN = 3, ROOM_CAP_MAX = 100, ROOM_CAP_DEFAULT = 10;
const ROOM_MEMBER_MAX = Number(process.env.ROOM_MEMBER_MAX) > 0 ? Math.floor(Number(process.env.ROOM_MEMBER_MAX)) : 5; // mỗi thành viên tối đa số phòng tự tạo (admin không giới hạn)
const ROOM_AUDIO_MAX = 3 * 1048576; // ghi âm tối đa 3 MB
const ROOM_IMG_MAX = (() => { const n = Number(process.env.ROOM_IMG_MAX_MB); return Number.isFinite(n) && n > 0 ? Math.floor(n * 1048576) : 0; })(); // 0 = không giới hạn ảnh
const ROOM_MEDIA_DIR = path.join(path.dirname(DATA_FILE), 'room-media');
const ROOM_MEDIA_RE = /^\/api\/rooms\/([\w-]+)\/media\/([a-f0-9]{32})$/;
const ROOM_MEDIA_TEXT = /^\[\[media:(img|aud):([a-f0-9]{32})\]\]$/;
const ROOM_KEY_TTL = 12 * 3600e3;
const roomMediaHits = new Map(), roomJoinHits = new Map();
const roomLocked = r => !!(r && r.pw);
// Quyền vào phòng khóa lưu trong db để không mất khi máy chủ khởi động lại
const roomGrantOf = (id, me) => ((db.roomGrants || {})[id + '|' + me] || 0);
function roomGrantSet(id, me) {
  db.roomGrants = db.roomGrants || {};
  const now = Date.now();
  for (const k of Object.keys(db.roomGrants)) if (db.roomGrants[k] < now) delete db.roomGrants[k];
  db.roomGrants[id + '|' + me] = now + ROOM_KEY_TTL;
}
function roomCanEnter(me, r) {
  if (!roomLocked(r)) return true;
  if (!me) return false;
  if (isAdmin(me)) return true;
  return roomGrantOf(r.id, me) > Date.now();
}
// Khóa mở kênh sự kiện: ký bằng db.secret nên vẫn kiểm tra được sau khi khởi động lại
function roomKeyMake(id) {
  const body = Buffer.from(JSON.stringify({ r: id, e: Date.now() + ROOM_KEY_TTL })).toString('base64url');
  return body + '.' + crypto.createHmac('sha256', db.secret).update('room|' + body).digest('base64url');
}
function roomKeyOk(key, id) {
  const [body, sig] = String(key || '').split('.');
  if (!body || !sig) return false;
  const good = crypto.createHmac('sha256', db.secret).update('room|' + body).digest('base64url');
  if (sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return false;
  try { const d = JSON.parse(Buffer.from(body, 'base64url').toString()); return d.r === id && d.e > Date.now(); } catch (e) { return false; }
}
// Số người đang có mặt trong phòng (trừ `except`), tính theo heartbeat còn hạn
function roomFreshCount(id, except) {
  const mem = roomPresence.get(id);
  if (!mem) return 0;
  const now = Date.now();
  let n = 0;
  for (const [u, t] of mem) if (u !== except && now - t < PRESENCE_TTL) n++;
  return n;
}
// Nhận ra âm thanh bằng vài byte đầu, không tin đuôi file do người gửi khai
function audioMime(file) {
  let fd;
  try {
    fd = fs.openSync(file, 'r');
    const b = Buffer.alloc(12);
    fs.readSync(fd, b, 0, 12, 0);
    if (b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) return 'audio/webm';
    if (b.toString('latin1', 0, 4) === 'OggS') return 'audio/ogg';
    if (b.toString('latin1', 0, 3) === 'ID3' || (b[0] === 0xff && (b[1] & 0xe0) === 0xe0)) return 'audio/mpeg';
    if (b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WAVE') return 'audio/wav';
    if (b.toString('latin1', 4, 8) === 'ftyp' && !/^(heic|heix|mif1|msf1|avif|avis)$/.test(b.toString('latin1', 8, 12))) return 'audio/mp4';
  } catch (e) { /* không đọc được thì coi như không phải âm thanh */ }
  finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch (e) { /* bỏ qua */ } } }
  return '';
}
// Tin nhắn ảnh/âm thanh chỉ được gửi khi tệp đã nằm trên máy chủ
function roomMediaOk(text) {
  const mm = ROOM_MEDIA_TEXT.exec(text);
  return !!mm && fs.existsSync(path.join(ROOM_MEDIA_DIR, mm[2]));
}
const roomPublic = r => ({ id: r.id, name: r.name, locked: roomLocked(r), capacity: r.capacity || 0, theme: r.theme || 'gold', track: r.track, playing: r.playing, pos: roomNow(r), now: Date.now(), chat: r.chat, listeners: roomListeners(r.id), voice: voiceList(r.id), people: roomPeople(r.id), at: r.at });
function roomPush(id) {
  const r = db.rooms[id], set = roomClients.get(id);
  if (!r || !set) return;
  const data = 'data: ' + JSON.stringify(roomPublic(r)) + '\n\n';
  for (const client of set) client.write(data);
}
const roomIdOf = p => p.split('/')[3];
const roomSafeThumb = x => (/^https:\/\/[^\s"'<>]+$/.test(String(x || '')) ? String(x).slice(0, 300) : '');

async function handleApi(req, res, url) {
  const p = url.pathname, m = req.method;

  // Thông tin công khai về lớp chống DDoS (hiển thị huy hiệu trên trang)
  if (m === 'GET' && p === '/api/shield') return send(res, 200, shieldInfo()), true;

  if (m === 'POST' && p === '/api/register') {
    if (limited(req, res)) return;
    const b = await readBody(req);
    const email = String(b.email ?? '').trim().toLowerCase(), pw = String(b.password ?? '');
    if (!EMAIL_RE.test(email) || email.length > 120) return fail(res, 400, 'Email không hợp lệ.');
    if (pw.length < 8 || pw.length > 100 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return fail(res, 400, 'Mật khẩu cần từ 8 đến 100 ký tự, gồm cả chữ cái và chữ số.');
    if (!TURNSTILE_SECRET) return fail(res, 503, 'Máy chủ chưa cấu hình Cloudflare Turnstile (TURNSTILE_SITE_KEY và TURNSTILE_SECRET).');
    if (!(await verifyTurnstile(b.turnstile, req))) return fail(res, 400, 'Xác minh Cloudflare không thành công. Hãy thử lại.');
    if (findByEmail(email)) return fail(res, 409, 'Email này đã đăng ký. Hãy đăng nhập.');
    const k = googleUsername(email);
    db.users[k] = { email, verified: true, ...hashPassword(pw), created: Date.now(), profile: { name: String(b.name ?? '').trim().slice(0, 60) || email.split('@')[0] } };
    save();
    return send(res, 201, { token: makeToken(k), username: k });
  }

  if (m === 'GET' && p === '/api/auth/verify') {
    const hash = sha256(url.searchParams.get('token') || '');
    const k = Object.keys(db.users).find(x => db.users[x].verify && db.users[x].verify.hash === hash);
    if (!k || db.users[k].verify.exp < Date.now()) {
      res.writeHead(302, { Location: '/#verifyerr=1' }); res.end(); return true;
    }
    delete db.users[k].verify;
    db.users[k].verified = true;
    save();
    res.writeHead(302, { Location: '/#verified=1' }); res.end(); return true;
  }

  if (m === 'POST' && p === '/api/login') {
    if (limited(req, res)) return;
    const b = await readBody(req);
    // Xác minh Cloudflare trước khi kiểm tra mật khẩu (bỏ qua nếu máy chủ chưa cấu hình khóa)
    if (TURNSTILE_SITE_KEY && TURNSTILE_SECRET && !(await verifyTurnstile(b.turnstile, req))) return fail(res, 400, 'Xác minh Cloudflare không thành công. Hãy thử lại.');
    const email = String(b.email ?? '').trim().toLowerCase();
    const k = findByEmail(email), user = k ? db.users[k] : null;
    if (!user) return fail(res, 401, 'Email này chưa đăng ký. Bạn cần đăng ký trước rồi mới đăng nhập.');
    if (!checkPassword(String(b.password ?? ''), user)) return fail(res, 401, 'Sai email hoặc mật khẩu.');
    if (user.banned) return fail(res, 403, 'Tài khoản này đã bị khóa.');
    if (user.verified === false) { user.verified = true; delete user.verify; save(); } // không còn yêu cầu xác nhận email
    return send(res, 200, { token: makeToken(k), username: k });
  }

  // Quên mật khẩu: gửi link đặt lại đến email. Luôn trả lời giống nhau để không lộ email nào đã đăng ký.
  if (m === 'POST' && p === '/api/auth/forgot') {
    if (limited(req, res)) return;
    const b = await readBody(req);
    const email = String(b.email ?? '').trim().toLowerCase();
    if (!EMAIL_RE.test(email) || email.length > 120) return fail(res, 400, 'Email không hợp lệ.');
    if (!RESEND_API_KEY && !BREVO_API_KEY && !DEV_MAIL_FILE) return fail(res, 503, 'Máy chủ chưa cấu hình gửi email. Hãy liên hệ quản trị viên.');
    const k = findByEmail(email), u = k ? db.users[k] : null;
    if (u && !u.banned && !(u.reset && u.reset.sent && Date.now() - u.reset.sent < 60000)) {
      const token = newVerifyToken();
      u.reset = { hash: sha256(token), exp: Date.now() + RESET_MINUTES * 60000, sent: Date.now() };
      save();
      try {
        await sendMail(email, 'DARKTOOL: đặt lại mật khẩu', resetMailHTML(googleBase(req) + '/#reset=' + encodeURIComponent(token)));
      } catch (e) {
        console.error('Lỗi gửi email đặt lại mật khẩu:', e.message);
      }
    }
    return send(res, 200, { ok: true });
  }

  // Đặt mật khẩu mới bằng link trong email
  if (m === 'POST' && p === '/api/auth/reset') {
    if (limited(req, res)) return;
    const b = await readBody(req);
    const token = String(b.token ?? ''), pw = String(b.password ?? '');
    if (!token || token.length > 200) return fail(res, 400, 'Link đặt lại mật khẩu không hợp lệ.');
    if (pw.length < 8 || pw.length > 100 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return fail(res, 400, 'Mật khẩu cần từ 8 đến 100 ký tự, gồm cả chữ cái và chữ số.');
    const k = findByReset(token);
    if (!k || db.users[k].reset.exp < Date.now()) return fail(res, 400, 'Link đặt lại mật khẩu đã hết hạn hoặc đã được dùng. Hãy yêu cầu link mới.');
    if (db.users[k].banned) return fail(res, 403, 'Tài khoản này đã bị khóa.');
    Object.assign(db.users[k], hashPassword(pw));
    delete db.users[k].reset;
    db.users[k].pwAt = Date.now();
    save();
    return send(res, 200, { ok: true });
  }

  // Admin gán email cho tài khoản cũ (chưa có email) và đánh dấu đã xác nhận
  if (m === 'POST' && p === '/api/admin/users/email') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên được làm việc này.');
    const b = await readBody(req);
    const k = key(clean(b.username, 24)), email = String(b.email ?? '').trim().toLowerCase();
    if (!db.users[k]) return fail(res, 404, 'Không tìm thấy tài khoản này.');
    if (!EMAIL_RE.test(email)) return fail(res, 400, 'Email không hợp lệ.');
    const other = findByEmail(email);
    if (other && other !== k) return fail(res, 409, 'Email này đã dùng ở tài khoản khác.');
    db.users[k].email = email;
    db.users[k].verified = true;
    delete db.users[k].verify;
    save();
    return send(res, 200, { username: k, email });
  }

  // Tài khoản quản trị được tích xanh
  if (m === 'GET' && p === '/api/verified') return send(res, 200, { users: Object.keys(db.users).filter(k => isAdmin(k)) }), true;
  // Hồ sơ công khai của một người dùng: không có email, mật khẩu
  if (m === 'GET' && p.startsWith('/api/users/')) {
    const k = key(decodeURIComponent(p.slice('/api/users/'.length)));
    if (!db.users[k]) return fail(res, 404, 'Không tìm thấy người dùng này.'), true;
    const tools = db.launch.items.filter(i => i.status === 'approved' && i.owner === k).sort((a, b) => b.created - a.created).map(launchApproved);
    const posts = db.posts.filter(x => x.author === k).sort((a, b) => b.created - a.created).slice(0, 30)
      .map(x => ({ id: x.id, category: x.category, tool: x.tool, text: x.text, created: x.created, votes: x.votes.length }));
    return send(res, 200, { ...publicProfile(k), tools, recent: posts }), true;
  }

  // Chế độ bảo trì lưu trên máy chủ: mọi khách đọc cùng một trạng thái
  if (m === 'GET' && p === '/api/site-status') {
    const maint = (db.site && db.site.maint) || { on: false, title: '', msg: '', eta: '' };
    return send(res, 200, { maint }), true;
  }
  // Tool online do quản trị viên đăng: chỉ admin thêm hoặc xóa, mọi người đều xem được
  if (m === 'GET' && p === '/api/admin-tools') { send(res, 200, { items: adminToolsOut() }); return true; }
  if (m === 'POST' && p === '/api/admin-tools') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên được đăng tool.'), true;
    const b = await readBody(req, 4 * 1024 * 1024);
    const title = clean(b.title, 80), tagline = clean(b.tagline, 120), desc = clean(b.desc, 600), url = clean(b.url, 300);
    const btn = clean(b.btn, 24) || 'Xem chi tiết', icon = clean(b.icon, 8), image = String(b.image ?? '');
    if (!title) return fail(res, 400, 'Nhập tên tool.'), true;
    if (!AT_URL_RE.test(url)) return fail(res, 400, 'Link tool phải bắt đầu bằng http:// hoặc https://'), true;
    if (image && !/^data:image\/(jpeg|png|webp);base64,/.test(image)) return fail(res, 400, 'Ảnh phải là JPG, PNG hoặc WebP.'), true;
    if (image.length > 2.8 * 1024 * 1024) return fail(res, 413, 'Ảnh quá lớn, hãy chọn ảnh nhỏ hơn.'), true;
    db.adminTools = db.adminTools || [];
    if (db.adminTools.length >= AT_MAX) return fail(res, 400, `Tối đa ${AT_MAX} tool. Xóa bớt trước khi đăng thêm.`), true;
    db.adminTools.push({ id: crypto.randomBytes(6).toString('hex'), title, tagline, desc, url, btn, icon, ...frameOf(b), image, created: Date.now(), by: me });
    save();
    return send(res, 201, { items: adminToolsOut() }), true;
  }
  const adtPut = p.match(/^\/api\/admin-tools\/([a-f0-9]{12})$/);
  if (m === 'PUT' && adtPut) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên được sửa tool.'), true;
    const it = (db.adminTools || []).find(x => x.id === adtPut[1]);
    if (!it) return fail(res, 404, 'Không tìm thấy tool này.'), true;
    const b = await readBody(req, 4 * 1024 * 1024);
    const title = clean(b.title, 80);
    if (!title) return fail(res, 400, 'Nhập tên tool.'), true;
    const url = clean(b.url, 300);
    if (!AT_URL_RE.test(url)) return fail(res, 400, 'Link tool phải bắt đầu bằng http:// hoặc https://'), true;
    const image = String(b.image ?? '');
    if (image && !/^data:image\/(jpeg|png|webp);base64,/.test(image)) return fail(res, 400, 'Ảnh phải là JPG, PNG hoặc WebP.'), true;
    if (image.length > 2.8 * 1024 * 1024) return fail(res, 413, 'Ảnh quá lớn, hãy chọn ảnh nhỏ hơn.'), true;
    Object.assign(it, { title, tagline: clean(b.tagline, 120), desc: clean(b.desc, 600), url, btn: clean(b.btn, 24) || 'Xem chi tiết', icon: clean(b.icon, 8), ...frameOf(b), updated: Date.now() });
    if (b.removeImage === true) it.image = '';
    else if (image) it.image = image;
    save();
    return send(res, 200, { items: adminToolsOut() }), true;
  }
  const adtDel = p.match(/^\/api\/admin-tools\/([a-f0-9]{12})$/);
  if (m === 'DELETE' && adtDel) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên được xóa tool.'), true;
    db.adminTools = (db.adminTools || []).filter(x => x.id !== adtDel[1]);
    save();
    return send(res, 200, { items: adminToolsOut() }), true;
  }
  // Trợ lý hỏi đáp miễn phí: trả lời theo câu hỏi thường gặp, không gọi API trả phí
  // Báo lỗi từng tool: thành viên gửi (kèm tối đa 3 ảnh chụp màn hình), quản trị viên xem và xóa
  if (m === 'POST' && p === '/api/bug-report') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Đăng nhập để báo lỗi.'), true;
    if (limited(req, res)) return true;
    const b = await readBody(req);
    const text = clean(b.text, 500), tool = clean(b.tool, 40), toolName = clean(b.toolName, 80);
    if (text.length < 5) return fail(res, 400, 'Mô tả lỗi cần ít nhất 5 ký tự.'), true;
    if (!tool) return fail(res, 400, 'Thiếu công cụ.'), true;
    const rawImgs = Array.isArray(b.images) ? b.images.slice(0, BUG_IMG_MAX) : [];
    const decoded = [];
    for (const r of rawImgs) {
      const img = decodeLaunchImg(r, BUG_IMG_BYTES);
      if (!img) return fail(res, 400, 'Ảnh phải là JPG, PNG hoặc WebP và nhỏ hơn ' + Math.round(BUG_IMG_BYTES / 1024) + ' KB.'), true;
      decoded.push(img);
    }
    const id = crypto.randomBytes(6).toString('hex');
    const images = [];
    try {
      fs.mkdirSync(BUG_IMG_DIR, { recursive: true });
      decoded.forEach((img, n) => {
        const file = id + '-' + n + '.' + img.ext;
        fs.writeFileSync(path.join(BUG_IMG_DIR, file), img.buf);
        images.push('/api/admin/bug-img/' + file);
      });
    } catch (e) {
      console.error('Lỗi lưu ảnh báo lỗi:', e.message);
      return fail(res, 500, 'Không lưu được ảnh. Hãy thử lại hoặc gửi không kèm ảnh.'), true;
    }
    db.bugReports = db.bugReports || [];
    db.bugReports.unshift({ id, tool, toolName, text, by: me, created: Date.now(), images });
    db.bugReports.slice(300).forEach(removeBugImgs);
    db.bugReports = db.bugReports.slice(0, 300);
    save();
    return send(res, 201, { ok: true }), true;
  }
  if (m === 'GET' && p === '/api/admin/bugs') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.'), true;
    return send(res, 200, { items: db.bugReports || [] }), true;
  }
  // Ảnh báo lỗi chỉ quản trị viên xem được (ảnh chụp màn hình có thể chứa thông tin riêng)
  const bugImg = p.match(BUG_IMG_RE);
  if (m === 'GET' && bugImg) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.'), true;
    const full = path.join(BUG_IMG_DIR, bugImg[1]);
    fs.stat(full, (err, st) => {
      if (err || !st.isFile()) return fail(res, 404, 'Không tìm thấy ảnh.');
      res.writeHead(200, {
        'Content-Type': LAUNCH_MIME[path.extname(full).slice(1)],
        'Content-Length': st.size,
        'Cache-Control': 'private, max-age=3600',
        'X-Content-Type-Options': 'nosniff',
      });
      fs.createReadStream(full).pipe(res);
    });
    return true;
  }
  const bugDel = p.match(/^\/api\/admin\/bugs\/([a-f0-9]{12})$/);
  if (m === 'DELETE' && bugDel) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.'), true;
    (db.bugReports || []).filter(x => x.id === bugDel[1]).forEach(removeBugImgs);
    db.bugReports = (db.bugReports || []).filter(x => x.id !== bugDel[1]);
    save();
    return send(res, 200, { items: db.bugReports }), true;
  }

  // Câu trả lời tự thêm cho trợ lý: admin quản lý
  if (m === 'GET' && p === '/api/admin/faq') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.'), true;
    return send(res, 200, { items: faqOut() }), true;
  }
  if (m === 'POST' && p === '/api/admin/faq') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.'), true;
    const b = await readBody(req);
    const keys = clean(b.keys, 300).split(',').map(s => aiNorm(s).trim()).filter(Boolean).slice(0, 10);
    const a = clean(b.a, 400);
    if (!keys.length) return fail(res, 400, 'Nhập ít nhất một từ khóa.'), true;
    if (!a) return fail(res, 400, 'Nhập câu trả lời.'), true;
    db.faqCustom = db.faqCustom || [];
    if (db.faqCustom.length >= 50) return fail(res, 400, 'Tối đa 50 câu trả lời tự thêm.'), true;
    db.faqCustom.push({ id: crypto.randomBytes(6).toString('hex'), k: keys, a });
    save();
    return send(res, 201, { items: faqOut() }), true;
  }
  const faqDel = p.match(/^\/api\/admin\/faq\/([a-f0-9]{12})$/);
  if (m === 'DELETE' && faqDel) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.'), true;
    db.faqCustom = (db.faqCustom || []).filter(x => x.id !== faqDel[1]);
    save();
    return send(res, 200, { items: faqOut() }), true;
  }
  // Admin kiểm tra cấu hình gửi email: gửi một thư thử đến email của chính admin
  if (m === 'POST' && p === '/api/admin/test-mail') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.'), true;
    const em = (db.users[me] || {}).email;
    if (!em) return fail(res, 400, 'Tài khoản admin chưa có email.'), true;
    try {
      await sendMail(em, 'DARKTOOL: email thử', '<p>Đây là email thử từ DARKTOOL. Nếu bạn nhận được thư này, cấu hình gửi email đã hoạt động.</p>');
      return send(res, 200, { ok: true, to: em }), true;
    } catch (e) {
      return fail(res, 502, e.message), true;
    }
  }
  if (m === 'GET' && p === '/api/partner-products') {
    const r = await getPartnerProducts();
    return send(res, 200, { items: r.items, live: r.live, buyUrl: PARTNER_BUY_URL }), true;
  }
  // Trợ lý code: cần khóa API mô hình AI trên máy chủ. Mỗi lượt trừ xu, lỗi thì hoàn xu.
  if (m === 'GET' && p === '/api/ai/code/config') return send(res, 200, { enabled: !!CODE_AI_KEY, cost: CODE_AI_COST_XU, maxChars: CODE_AI_MAX_CHARS }), true;
  if (m === 'POST' && p === '/api/ai/code') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Đăng nhập để dùng trợ lý code.'), true;
    if (!CODE_AI_KEY) return fail(res, 503, 'Trợ lý code chưa được bật trên máy chủ (thiếu ANTHROPIC_API_KEY).'), true;
    if (!rateOk(codeAiHits, me, 6, 60000)) return fail(res, 429, 'Bạn hỏi quá nhanh, chờ một phút rồi thử lại.'), true;
    const b = await readBody(req, 64 * 1024);
    const mode = ['write', 'explain', 'fix', 'review'].includes(b.mode) ? b.mode : 'write';
    const prompt = clean(b.prompt, CODE_AI_MAX_CHARS), code = clean(b.code, CODE_AI_MAX_CHARS);
    if (prompt.length < 4 && !code) return fail(res, 400, 'Hãy mô tả điều bạn cần hoặc dán đoạn code vào.'), true;
    if (!xuSpend(me, CODE_AI_COST_XU, 'Trợ lý code')) return fail(res, 402, 'Không đủ xu: mỗi lượt cần ' + CODE_AI_COST_XU + ' xu, bạn đang có ' + xuBalance(me) + ' xu.'), true;
    const task = { write: 'Viết code theo yêu cầu.', explain: 'Giải thích đoạn code, từng phần ngắn gọn.', fix: 'Tìm và sửa lỗi trong đoạn code, nói rõ nguyên nhân rồi đưa bản đã sửa.', review: 'Đánh giá đoạn code: lỗi, rủi ro bảo mật, hiệu năng, cách làm gọn hơn.' }[mode];
    let content = task + '\n\n' + (prompt ? 'Yêu cầu: ' + prompt + '\n\n' : '') + (code ? 'Code:\n```\n' + code + '\n```' : '');
    try {
      const r = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST', signal: AbortSignal.timeout(60000),
        headers: { 'x-api-key': CODE_AI_KEY, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
        body: JSON.stringify({ model: CODE_AI_MODEL, max_tokens: 1500, system: 'Bạn là trợ lý lập trình của DARKTOOL. Trả lời bằng tiếng Việt, ngắn gọn, chính xác. Code đặt trong khối ```ngôn_ngữ. Không bịa thư viện hay hàm không tồn tại.', messages: [{ role: 'user', content }] }),
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error('mã ' + r.status + ((d.error && d.error.message) ? ': ' + d.error.message : ''));
      const reply = (d.content || []).filter(x => x.type === 'text').map(x => x.text).join('\n').trim();
      if (!reply) throw new Error('trả lời trống');
      return send(res, 200, { reply, balance: xuBalance(me), cost: CODE_AI_COST_XU }), true;
    } catch (e) {
      xuAdd(me, CODE_AI_COST_XU, 'Hoàn xu: trợ lý code gặp lỗi');
      save();
      console.error('Lỗi trợ lý code:', e.message);
      return fail(res, 502, 'Trợ lý code đang gặp lỗi, xu đã được hoàn lại. Hãy thử lại sau.'), true;
    }
  }
  if (m === 'POST' && p === '/api/ai/ask') {
    const b = await readBody(req);
    const last = (Array.isArray(b.messages) ? b.messages : []).filter(x => x && x.role === 'user').pop();
    const q = clean(last && last.content, 500);
    if (!q) return fail(res, 400, 'Nhập câu hỏi.'), true;
    return send(res, 200, aiAnswer(q)), true;
  }
  if (m === 'POST' && p === '/api/admin/maint') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên được bật hoặc tắt bảo trì.'), true;
    const b = await readBody(req);
    const maint = { on: b.on === true, title: clean(b.title, 80), msg: clean(b.msg, 200), eta: clean(b.eta, 40) };
    db.site = { ...(db.site || {}), maint };
    save();
    bot.announce(maint.on ? '🛠️ DarkTool đang bảo trì. ' + maint.msg : '✅ DarkTool đã hoạt động trở lại.').catch(() => {});
    return send(res, 200, { maint }), true;
  }

  // ---------- Đăng nhập Google ----------
  if (m === 'GET' && p === '/api/auth/config') return send(res, 200, { google: !!GOOGLE_CLIENT_ID, facebook: !!(FB_APP_ID && FB_APP_SECRET), discord: !!(DISCORD_CLIENT_ID && DISCORD_CLIENT_SECRET), github: !!(GITHUB_CLIENT_ID && GITHUB_CLIENT_SECRET), telegram: !!(TELEGRAM_CLIENT_ID && TELEGRAM_CLIENT_SECRET), turnstile: TURNSTILE_SITE_KEY });

  if (m === 'GET' && p === '/api/auth/google') {
    if (!GOOGLE_CLIENT_ID) { res.writeHead(302, { Location: '/#gerr=' + encodeURIComponent('Chưa cấu hình đăng nhập Google.') }); res.end(); return; }
    const state = newState(url);
    for (const [s, v] of oauthStates) if (v < Date.now()) oauthStates.delete(s);
    oauthStates.set(state, Date.now() + 10 * 60000);
    const q = new URLSearchParams({
      client_id: GOOGLE_CLIENT_ID, redirect_uri: googleBase(req) + '/api/auth/google/callback',
      response_type: 'code', scope: 'openid email profile', state, prompt: 'select_account',
    });
    res.writeHead(302, { Location: 'https://accounts.google.com/o/oauth2/v2/auth?' + q.toString() });
    res.end();
    return;
  }

  if (m === 'GET' && p === '/api/auth/google/callback') {
    const bail = msg => { res.writeHead(302, { Location: '/#gerr=' + encodeURIComponent(msg) }); res.end(); };
    if (!GOOGLE_CLIENT_ID) return bail('Chưa cấu hình đăng nhập Google.');
    if (url.searchParams.get('error')) return bail('Bạn đã huỷ đăng nhập Google.');
    const state = url.searchParams.get('state') || '', code = url.searchParams.get('code') || '';
    const okState = oauthStates.has(state) && oauthStates.get(state) > Date.now();
    oauthStates.delete(state);
    if (!code || !okState) return bail('Phiên đăng nhập Google đã hết hạn, hãy thử lại.');
    try {
      const tr = await fetch(GOOGLE_TOKEN_URL, {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ code, client_id: GOOGLE_CLIENT_ID, client_secret: GOOGLE_CLIENT_SECRET,
          redirect_uri: googleBase(req) + '/api/auth/google/callback', grant_type: 'authorization_code' }),
      });
      const tj = await tr.json().catch(() => ({}));
      if (!tr.ok || !tj.access_token) return bail('Google từ chối đăng nhập, hãy thử lại.');
      const ur = await fetch(GOOGLE_USERINFO_URL, { headers: { Authorization: 'Bearer ' + tj.access_token } });
      const info = await ur.json().catch(() => ({}));
      if (!ur.ok || !info.sub) return bail('Không lấy được thông tin tài khoản Google.');
      if (!info.email || info.email_verified === false) return bail('Email Google này chưa được xác minh.');
      let k = Object.keys(db.users).find(x => db.users[x].google === info.sub);
      if (!k) {
        if (!state.endsWith('.r')) return bail(mustRegister('Google'));
        k = googleUsername(info.email);
        db.users[k] = { google: info.sub, email: info.email, created: Date.now(), profile: { name: clean(info.name || '', 40) } };
        save();
      }
      if (db.users[k].banned) return bail('Tài khoản này đã bị khóa.');
      res.writeHead(302, { Location: '/#gtoken=' + encodeURIComponent(makeToken(k)) });
      res.end();
      return;
    } catch (e) {
      return bail('Không kết nối được Google, hãy thử lại sau.');
    }
  }

  // ---------- Đăng nhập Facebook ----------
  if (m === 'GET' && (p === '/api/auth/facebook' || p === '/api/auth/facebook/callback')) {
    const go = hash => { res.writeHead(302, { Location: '/#' + hash }); res.end(); };
    const bail = msg => go('gerr=' + encodeURIComponent(msg));
    if (!FB_APP_ID || !FB_APP_SECRET) return bail('Chưa cấu hình đăng nhập Facebook.');
    const redirectUri = googleBase(req) + '/api/auth/facebook/callback';
    if (p === '/api/auth/facebook') {
      const state = newState(url);
      for (const [s, v] of fStates) if (v < Date.now()) fStates.delete(s);
      fStates.set(state, Date.now() + 10 * 60000);
      const q = new URLSearchParams({ client_id: FB_APP_ID, redirect_uri: redirectUri, state, scope: 'public_profile,email' });
      res.writeHead(302, { Location: 'https://www.facebook.com/v25.0/dialog/oauth?' + q.toString() });
      res.end();
      return;
    }
    if (url.searchParams.get('error')) return bail('Bạn đã huỷ đăng nhập Facebook.');
    const state = url.searchParams.get('state') || '', code = url.searchParams.get('code') || '';
    const okState = fStates.has(state) && fStates.get(state) > Date.now();
    fStates.delete(state);
    if (!code || !okState) return bail('Phiên đăng nhập Facebook đã hết hạn, hãy thử lại.');
    try {
      const tr = await fetch(FB_GRAPH + '/oauth/access_token?' + new URLSearchParams({ client_id: FB_APP_ID, client_secret: FB_APP_SECRET, redirect_uri: redirectUri, code }));
      const tj = await tr.json().catch(() => ({}));
      if (!tr.ok || !tj.access_token) return bail('Facebook từ chối đăng nhập, hãy thử lại.');
      const proof = crypto.createHmac('sha256', FB_APP_SECRET).update(tj.access_token).digest('hex');
      const ur = await fetch(FB_GRAPH + '/me?' + new URLSearchParams({ fields: 'id,name,email', access_token: tj.access_token, appsecret_proof: proof }));
      const info = await ur.json().catch(() => ({}));
      if (!ur.ok || !info.id) return bail('Không lấy được thông tin tài khoản Facebook.');
      let k = Object.keys(db.users).find(x => db.users[x].facebook === info.id);
      if (!k) {
        if (!state.endsWith('.r')) return bail(mustRegister('Facebook'));
        // Không tự gộp vào tài khoản trùng email, và không lưu trùng email
        const raw = String(info.email || '').trim().toLowerCase();
        const email = raw && !findByEmail(raw) ? raw : '';
        k = googleUsername((raw.split('@')[0] || 'fb' + info.id.slice(-6)) + '@facebook');
        db.users[k] = { facebook: info.id, email, created: Date.now(), profile: { name: clean(info.name || '', 40) } };
        save();
      }
      if (db.users[k].banned) return bail('Tài khoản này đã bị khóa.');
      return go('gtoken=' + encodeURIComponent(makeToken(k)));
    } catch (e) {
      return bail('Không kết nối được Facebook, hãy thử lại sau.');
    }
  }

  // ---------- Đăng nhập GitHub và Telegram ----------
  const extra = p.match(/^\/api\/auth\/(github|telegram)(\/callback)?$/);
  if (m === 'GET' && extra) {
    const provider = extra[1], label = provider === 'github' ? 'GitHub' : 'Telegram';
    const go = hash => { res.writeHead(302, { Location: '/#' + hash }); res.end(); };
    const bail = msg => go('gerr=' + encodeURIComponent(msg));
    const id = provider === 'github' ? GITHUB_CLIENT_ID : TELEGRAM_CLIENT_ID;
    const secret = provider === 'github' ? GITHUB_CLIENT_SECRET : TELEGRAM_CLIENT_SECRET;
    if (!id || !secret) return bail('Chưa cấu hình đăng nhập ' + label + '.');
    const redirectUri = discordBase(req) + '/api/auth/' + provider + '/callback';

    if (!extra[2]) {
      const state = newState(url), verifier = crypto.randomBytes(32).toString('base64url');
      for (const [s, v] of xStates) if (v.exp < Date.now()) xStates.delete(s);
      xStates.set(state, { provider, verifier, exp: Date.now() + 10 * 60000 });
      const q = new URLSearchParams({ client_id: id, redirect_uri: redirectUri, state });
      if (provider === 'github') q.set('scope', 'read:user user:email');
      else {
        q.set('response_type', 'code');
        q.set('scope', 'openid profile');
        q.set('code_challenge', crypto.createHash('sha256').update(verifier).digest('base64url'));
        q.set('code_challenge_method', 'S256');
      }
      const authUrl = provider === 'github' ? 'https://github.com/login/oauth/authorize' : 'https://oauth.telegram.org/auth';
      res.writeHead(302, { Location: authUrl + '?' + q.toString() });
      res.end();
      return;
    }

    if (url.searchParams.get('error')) return bail('Bạn đã huỷ đăng nhập ' + label + '.');
    const state = url.searchParams.get('state') || '', code = url.searchParams.get('code') || '';
    const saved = xStates.get(state);
    xStates.delete(state);
    if (!code || !saved || saved.provider !== provider || saved.exp < Date.now()) return bail('Phiên đăng nhập ' + label + ' đã hết hạn, hãy thử lại.');
    try {
      let uid, login, name, email = '';
      if (provider === 'github') {
        const tr = await fetch('https://github.com/login/oauth/access_token', {
          method: 'POST', headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ client_id: id, client_secret: secret, code, redirect_uri: redirectUri }),
        });
        const tj = await tr.json().catch(() => ({}));
        if (!tr.ok || !tj.access_token) return bail('GitHub từ chối đăng nhập, hãy thử lại.');
        const headers = { Authorization: 'Bearer ' + tj.access_token, Accept: 'application/vnd.github+json', 'User-Agent': 'DarkTool' };
        const ur = await fetch('https://api.github.com/user', { headers });
        const info = await ur.json().catch(() => ({}));
        if (!ur.ok || !info.id) return bail('Không lấy được thông tin tài khoản GitHub.');
        const er = await fetch('https://api.github.com/user/emails', { headers });
        const list = await er.json().catch(() => []);
        const main = Array.isArray(list) && list.find(x => x.primary && x.verified);
        if (main) email = String(main.email).trim().toLowerCase();
        uid = String(info.id); login = info.login; name = info.name || info.login;
      } else {
        const tr = await fetch('https://oauth.telegram.org/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: 'Basic ' + Buffer.from(id + ':' + secret).toString('base64') },
          body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri, client_id: id, code_verifier: saved.verifier }),
        });
        const tj = await tr.json().catch(() => ({}));
        if (!tr.ok || !tj.id_token) return bail('Telegram từ chối đăng nhập, hãy thử lại.');
        // id_token nhận thẳng từ Telegram qua HTTPS; kiểm tra nơi cấp, đúng bot và còn hạn
        const info = JSON.parse(Buffer.from(tj.id_token.split('.')[1], 'base64url').toString('utf8'));
        if (info.iss !== 'https://oauth.telegram.org' || String(info.aud) !== id || !(info.exp * 1000 > Date.now()) || !info.sub)
          return bail('Không lấy được thông tin tài khoản Telegram.');
        uid = String(info.sub); login = info.preferred_username || 'tg' + uid.slice(-6); name = info.name || login;
      }
      let k = Object.keys(db.users).find(x => db.users[x][provider] === uid);
      if (!k) {
        if (!state.endsWith('.r')) return bail(mustRegister(label));
        // Không tự gộp vào tài khoản trùng email, và không lưu trùng email
        k = googleUsername(login + '@' + provider);
        db.users[k] = { [provider]: uid, email: email && !findByEmail(email) ? email : '', created: Date.now(), profile: { name: clean(name, 40) } };
        save();
      }
      if (db.users[k].banned) return bail('Tài khoản này đã bị khóa.');
      return go('gtoken=' + encodeURIComponent(makeToken(k)));
    } catch (e) {
      return bail('Không kết nối được ' + label + ', hãy thử lại sau.');
    }
  }

  if (m === 'GET' && p === '/api/auth/discord') {
    if (!DISCORD_CLIENT_ID || !DISCORD_CLIENT_SECRET) { res.writeHead(302, { Location: '/#derr=' + encodeURIComponent('Chưa cấu hình đăng nhập Discord.') }); res.end(); return; }
    const state = newState(url);
    for (const [s, v] of dStates) if (v < Date.now()) dStates.delete(s);
    dStates.set(state, Date.now() + 10 * 60000);
    const q = new URLSearchParams({
      client_id: DISCORD_CLIENT_ID, redirect_uri: discordBase(req) + '/api/auth/discord/callback',
      response_type: 'code', scope: 'identify email', state,
    });
    res.writeHead(302, { Location: 'https://discord.com/oauth2/authorize?' + q.toString() });
    res.end();
    return;
  }

  if (m === 'GET' && p === '/api/auth/discord/callback') {
    const bail = msg => { res.writeHead(302, { Location: '/#derr=' + encodeURIComponent(msg) }); res.end(); };
    if (!DISCORD_CLIENT_ID || !DISCORD_CLIENT_SECRET) return bail('Chưa cấu hình đăng nhập Discord.');
    if (url.searchParams.get('error')) return bail('Bạn đã huỷ đăng nhập Discord.');
    const state = url.searchParams.get('state') || '', code = url.searchParams.get('code') || '';
    const okState = dStates.has(state) && dStates.get(state) > Date.now();
    dStates.delete(state);
    if (!code || !okState) return bail('Phiên đăng nhập Discord đã hết hạn, hãy thử lại.');
    try {
      const tr = await fetch('https://discord.com/api/oauth2/token', {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ client_id: DISCORD_CLIENT_ID, client_secret: DISCORD_CLIENT_SECRET,
          grant_type: 'authorization_code', code, redirect_uri: discordBase(req) + '/api/auth/discord/callback' }),
      });
      const tj = await tr.json().catch(() => ({}));
      if (!tr.ok || !tj.access_token) return bail('Discord từ chối đăng nhập, hãy thử lại.');
      const ur = await fetch('https://discord.com/api/users/@me', { headers: { Authorization: 'Bearer ' + tj.access_token } });
      const info = await ur.json().catch(() => ({}));
      if (!ur.ok || !info.id) return bail('Không lấy được thông tin tài khoản Discord.');
      let k = Object.keys(db.users).find(x => db.users[x].discord === info.id);
      if (!k) {
        if (!state.endsWith('.r')) return bail(mustRegister('Discord'));
        // Không tự gộp theo email, vì email đăng ký bằng mật khẩu chưa được xác nhận
        const email = info.verified && info.email ? String(info.email).trim().toLowerCase() : '';
        if (email && findByEmail(email)) return bail('Email này đã có tài khoản. Hãy đăng nhập bằng mật khẩu, hoặc dùng "Quên mật khẩu".');
        k = googleUsername((info.username || 'user') + '@discord'); // tên đăng nhập lấy từ tên Discord, tự thêm đuôi nếu trùng
        db.users[k] = { discord: info.id, email, created: Date.now(), profile: { name: clean(info.global_name || info.username || '', 40) } };
        save();
      }
      if (db.users[k].banned) return bail('Tài khoản này đã bị khóa.');
      res.writeHead(302, { Location: '/#dtoken=' + encodeURIComponent(makeToken(k)) });
      res.end();
      return;
    } catch (e) {
      return bail('Không kết nối được Discord, hãy thử lại sau.');
    }
  }

  // ---------- Bot Discord: cấu hình, thông báo, lịch sử ticket ----------
  if (m === 'GET' && p === '/api/discord/invite') return send(res, 200, { url: (db.botCfg || {}).inviteUrl || 'https://discord.gg/zYYtB7ky2b' });
  if (p === '/api/admin/discord') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.');
    if (m === 'GET') return send(res, 200, { cfg: db.botCfg || {}, tickets: db.botTickets || [] });
    if (m !== 'POST') return fail(res, 405, 'Không hỗ trợ thao tác này.');
    const b = await readBody(req);
    if (typeof b.announce === 'string') {
      const text = clean(b.announce, 1900);
      if (!text) return fail(res, 400, 'Nhập nội dung thông báo.');
      const err = await bot.announce(text);
      return err ? fail(res, 400, err) : send(res, 200, { ok: true });
    }
    const id = v => (/^\d{15,22}$/.test(clean(v, 30)) ? clean(v, 30) : '');
    const invite = clean(b.inviteUrl, 100);
    db.botCfg = {
      staffRole: id(b.staffRole), announceChannel: id(b.announceChannel), ticketsOn: b.ticketsOn !== false,
      inviteUrl: /^https:\/\/(discord\.gg|discord\.com\/invite)\/[\w-]+$/.test(invite) ? invite : '',
      supportText: clean(b.supportText, 500),
    };
    save();
    return send(res, 200, { cfg: db.botCfg });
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
    if (nitroActive(me)) {
      if (b.bannerFx !== undefined) pr.bannerFx = ['', 'aurora', 'stars', 'wave', 'neon'].includes(b.bannerFx) ? b.bannerFx : '';
      if (b.accent !== undefined) pr.accent = /^#[0-9a-fA-F]{6}$/.test(String(b.accent)) ? String(b.accent) : '';
    }
    save();
    return send(res, 200, publicProfile(me));
  }

  if (m === 'PUT' && (p === '/api/avatar' || p === '/api/cover')) {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Chưa đăng nhập.');
    const b = await readBody(req), field = p === '/api/avatar' ? 'avatar' : 'cover';
    if (field === 'avatar') db.users[me].avatarV = Date.now();
    const data = String(b.dataUrl ?? '');
    if (!data) {
      delete db.users[me].profile[field];
    } else {
      if (!/^data:image\/(jpeg|png|webp|gif);base64,/.test(data)) return fail(res, 400, 'Ảnh phải là JPG, PNG, WebP hoặc GIF.');
      if (/^data:image\/gif/.test(data) && (field !== 'cover' || !nitroActive(me))) return fail(res, 403, 'Ảnh GIF chỉ dùng làm banner khi có Nitro Booster.');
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
        voted: !!me && x.votes.includes(me), mine: x.author === me, deco: decoOf(x.author), av: avVOf(x.author), roles: userRoles(x.author),
      })),
    });
  }

  if (m === 'GET' && p === '/api/rooms') {
    return send(res, 200, { rooms: Object.values(db.rooms).map(r => ({ id: r.id, name: r.name, track: r.track, playing: r.playing, listeners: roomListeners(r.id), locked: roomLocked(r), capacity: r.capacity || 0, theme: r.theme || 'gold' })) });
  }
  if (m === 'POST' && p === '/api/rooms') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để tạo phòng.');
    if (!isAdmin(me) && Object.values(db.rooms).filter(x => x.createdBy === me).length >= ROOM_MEMBER_MAX) return fail(res, 403, 'Mỗi thành viên tối đa ' + ROOM_MEMBER_MAX + ' phòng. Hãy nhờ quản trị viên xóa bớt.');
    const b = await readBody(req);
    const name = clean(b.name, 40);
    if (name.length < 2) return fail(res, 400, 'Tên phòng cần ít nhất 2 ký tự.');
    const id = crypto.randomBytes(5).toString('hex');
    const pw = String(b.password ?? '').trim().slice(0, 40);
    const cap = b.capacity === undefined || b.capacity === '' ? ROOM_CAP_DEFAULT : Math.floor(Number(b.capacity));
    if (!Number.isFinite(cap) || cap < ROOM_CAP_MIN || cap > ROOM_CAP_MAX) return fail(res, 400, 'Số người trong phòng cần từ ' + ROOM_CAP_MIN + ' đến ' + ROOM_CAP_MAX + '.');
    const room = { id, name, createdBy: me, created: Date.now(), track: null, playing: false, pos: 0, at: Date.now(), chat: [], capacity: cap, theme: ROOM_THEMES.includes(b.theme) ? b.theme : 'gold' };
    if (pw) room.pw = hashPassword(pw);
    db.rooms[id] = room;
    save();
    return send(res, 201, { id });
  }
  if (m === 'GET' && /^\/api\/rooms\/[\w-]+\/events$/.test(p)) {
    const id = roomIdOf(p), r = db.rooms[id];
    if (!r) return fail(res, 404, 'Không tìm thấy phòng.');
    if (roomLocked(r) && !roomKeyOk(url.searchParams.get('k'), id)) return fail(res, 403, 'Phòng có mật khẩu. Hãy nhập mật khẩu trước.');
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
    if (!roomClients.has(id)) roomClients.set(id, new Set());
    roomClients.get(id).add(res);
    res.write('data: ' + JSON.stringify(roomPublic(r)) + '\n\n');
    roomPush(id);
    const hb = setInterval(() => res.write(': ping\n\n'), 25000);
    req.on('close', () => {
      clearInterval(hb);
      const set = roomClients.get(id);
      if (set) set.delete(res);
      roomPush(id);
    });
    return;
  }
  if (m === 'POST' && /^\/api\/rooms\/[\w-]+\/play$/.test(p)) {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để điều khiển phát nhạc.');
    const r = db.rooms[roomIdOf(p)];
    if (!r) return fail(res, 404, 'Không tìm thấy phòng.');
    if (!roomCanEnter(me, r)) return fail(res, 403, 'Bạn cần nhập mật khẩu phòng trước.');
    const b = await readBody(req);
    const act = String(b.action || '');
    if (act === 'track') {
      const t = b.track || {};
      if (!/^[\w-]{11}$/.test(String(t.id || ''))) return fail(res, 400, 'Mã video không hợp lệ.');
      r.track = { id: String(t.id), title: clean(t.title, 120) || 'Không rõ tên bài', channel: clean(t.channel, 80), thumb: roomSafeThumb(t.thumb) };
      r.playing = true; r.pos = 0; r.at = Date.now();
    } else if (act === 'toggle') {
      if (!r.track) return fail(res, 400, 'Phòng chưa có bài nào.');
      r.pos = roomNow(r); r.at = Date.now(); r.playing = !r.playing;
    } else if (act === 'seek') {
      if (!r.track) return fail(res, 400, 'Phòng chưa có bài nào.');
      r.pos = Math.max(0, Number(b.pos) || 0); r.at = Date.now();
    } else {
      return fail(res, 400, 'Thao tác không hợp lệ.');
    }
    save(); roomPush(r.id);
    return send(res, 200, { ok: true });
  }
  if (m === 'POST' && /^\/api\/rooms\/[\w-]+\/chat$/.test(p)) {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để chat.');
    const r = db.rooms[roomIdOf(p)];
    if (!r) return fail(res, 404, 'Không tìm thấy phòng.');
    if (!roomCanEnter(me, r)) return fail(res, 403, 'Bạn cần nhập mật khẩu phòng trước.');
    const now = Date.now();
    if (now - (roomLastChat.get(me) || 0) < ROOM_CHAT_GAP) return fail(res, 429, 'Chờ 2 giây giữa các tin nhắn.');
    const b = await readBody(req);
    const text = clean(b.text, 200);
    if (!text) return fail(res, 400, 'Tin nhắn trống.');
    if (text.startsWith('[[media:') && !roomMediaOk(text)) return fail(res, 400, 'Tệp không hợp lệ hoặc đã mất.');
    roomLastChat.set(me, now);
    r.chat.push({ id: crypto.randomBytes(4).toString('hex'), author: me, text, t: now });
    r.chat = r.chat.slice(-ROOM_CHAT_MAX);
    save(); roomPush(r.id);
    return send(res, 201, { ok: true });
  }
  if (m === 'POST' && /^\/api\/rooms\/[\w-]+\/chat\/delete$/.test(p)) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên mới xóa được tin nhắn.');
    const r = db.rooms[roomIdOf(p)];
    if (!r) return fail(res, 404, 'Không tìm thấy phòng.');
    const b = await readBody(req);
    r.chat = r.chat.filter(x => x.id !== String(b.id || ''));
    save(); roomPush(r.id);
    return send(res, 200, { ok: true });
  }
  // ----- Phòng có mật khẩu: nhập mật khẩu để vào, nhận khóa mở sự kiện -----
  if (m === 'POST' && /^\/api\/rooms\/[\w-]+\/join$/.test(p)) {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để vào phòng.');
    const id = roomIdOf(p), r = db.rooms[id];
    if (!r) return fail(res, 404, 'Không tìm thấy phòng.');
    const b = await readBody(req, 1024);
    if (!rateOk(roomJoinHits, me + ':' + id, 10, 60000)) return fail(res, 429, 'Nhập sai quá nhiều lần, chờ một phút rồi thử lại.');
    if (roomLocked(r) && !isAdmin(me) && !checkPassword(String(b.password ?? ''), r.pw)) return fail(res, 403, 'Mật khẩu không đúng.');
    if (r.capacity && !isAdmin(me)) {
      const cur = (roomPresence.get(id) || new Map()).get(me);
      const here = !!cur && Date.now() - cur < PRESENCE_TTL;
      if (!here && roomFreshCount(id, me) >= r.capacity) return fail(res, 409, 'Phòng đã đủ ' + r.capacity + ' người.');
    }
    roomGrantSet(id, me); save();
    return send(res, 200, { ok: true, key: roomKeyMake(id) });
  }
  // ----- Giao diện phòng (chỉ admin) -----
  if (m === 'POST' && /^\/api\/rooms\/[\w-]+\/settings$/.test(p)) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên mới đổi được giao diện phòng.');
    const r = db.rooms[roomIdOf(p)];
    if (!r) return fail(res, 404, 'Không tìm thấy phòng.');
    const b = await readBody(req, 1024);
    if (!ROOM_THEMES.includes(b.theme)) return fail(res, 400, 'Giao diện không hợp lệ.');
    r.theme = b.theme; save(); roomPush(r.id);
    return send(res, 200, { ok: true });
  }
  // ----- Gửi ảnh từ máy hoặc ghi âm: ghi thẳng ra đĩa như file chat, ảnh không giới hạn dung lượng -----
  if (m === 'POST' && /^\/api\/rooms\/[\w-]+\/media$/.test(p)) {
    const me = authUser(req);
    const stop = (code, msgText) => { res.on('finish', () => req.destroy()); return fail(res, code, msgText); };
    if (!me) return stop(401, 'Cần đăng nhập để gửi ảnh hoặc ghi âm.');
    const id = roomIdOf(p), r = db.rooms[id];
    if (!r) return stop(404, 'Không tìm thấy phòng.');
    if (!roomCanEnter(me, r)) return stop(403, 'Bạn cần nhập mật khẩu phòng trước.');
    if (!rateOk(roomMediaHits, me, 20, 60000)) return stop(429, 'Gửi quá nhanh, chờ một phút rồi thử lại.');
    const len = Number(req.headers['content-length']);
    if (!Number.isFinite(len) || len <= 0) return stop(400, 'Tệp trống hoặc thiếu thông tin dung lượng.');
    if (ROOM_IMG_MAX && len > ROOM_IMG_MAX) return stop(413, 'Ảnh quá lớn. Tối đa ' + Math.round(ROOM_IMG_MAX / 1048576) + ' MB.');
    const fid = crypto.randomBytes(16).toString('hex');
    const tmp = path.join(ROOM_MEDIA_DIR, fid + '.part'), dest = path.join(ROOM_MEDIA_DIR, fid);
    let size = 0;
    try {
      fs.mkdirSync(ROOM_MEDIA_DIR, { recursive: true });
      await new Promise((ok, bad) => {
        const ws = fs.createWriteStream(tmp);
        req.on('data', c => { size += c.length; });
        req.on('aborted', () => { bad(new Error('ABORTED')); ws.destroy(); });
        req.on('error', bad);
        ws.on('error', bad);
        ws.on('finish', ok);
        req.pipe(ws);
      });
      if (!size) throw new Error('EMPTY');
    } catch (e) {
      try { fs.unlinkSync(tmp); } catch (x) { /* chưa có file tạm thì bỏ qua */ }
      if (res.writableEnded || res.destroyed) return;
      if (e.message === 'EMPTY') return fail(res, 400, 'Tệp trống.');
      console.error('Lỗi nhận file phòng nghe:', e.message);
      return fail(res, e.code === 'ENOSPC' ? 507 : 500, e.code === 'ENOSPC' ? 'Máy chủ hết dung lượng lưu trữ.' : 'Không nhận được tệp, hãy thử lại.');
    }
    const img = chatImgType(tmp), mime = img || audioMime(tmp);
    if (!mime) { try { fs.unlinkSync(tmp); } catch (x) { /* bỏ qua */ } return fail(res, 415, 'Chỉ nhận ảnh (PNG, JPG, GIF, WEBP) hoặc âm thanh (WebM, MP4, OGG, MP3, WAV).'); }
    if (!img && size > ROOM_AUDIO_MAX) { try { fs.unlinkSync(tmp); } catch (x) { /* bỏ qua */ } return fail(res, 413, 'Âm thanh tối đa 3 MB.'); }
    fs.renameSync(tmp, dest);
    return send(res, 201, { ok: true, id: fid, kind: img ? 'img' : 'aud' });
  }
  // Xem ảnh hoặc nghe âm thanh trong phòng: địa chỉ có mã ngẫu nhiên 32 ký tự, file luôn nằm trong khung cách ly
  const rmMediaMatch = p.match(ROOM_MEDIA_RE);
  if (m === 'GET' && rmMediaMatch) {
    if (!db.rooms[rmMediaMatch[1]]) return fail(res, 404, 'Không tìm thấy phòng.');
    const full = path.join(ROOM_MEDIA_DIR, rmMediaMatch[2]);
    fs.stat(full, (err, st) => {
      if (err || !st.isFile()) return fail(res, 404, 'File không còn trên máy chủ.');
      const mime = chatImgType(full) || audioMime(full) || 'application/octet-stream';
      res.writeHead(200, {
        'Content-Type': mime,
        'Content-Length': st.size,
        'Content-Disposition': mime === 'application/octet-stream' ? 'attachment' : 'inline',
        'Cache-Control': 'private, max-age=3600',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; sandbox",
      });
      const rs = fs.createReadStream(full);
      rs.on('error', () => res.destroy());
      rs.pipe(res);
    });
    return;
  }
  // ----- Xóa phòng (chỉ admin): đuổi mọi người ra, dọn voice, file ảnh/voice và quyền vào -----
  if (m === 'POST' && /^\/api\/rooms\/[\w-]+\/delete$/.test(p)) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên mới xóa được phòng.');
    const id = roomIdOf(p), r = db.rooms[id];
    if (!r) return fail(res, 404, 'Không tìm thấy phòng.');
    await readBody(req, 1024).catch(() => {});
    for (const msg of r.chat) {
      const mm = ROOM_MEDIA_TEXT.exec(String(msg.text || ''));
      if (mm) { try { fs.unlinkSync(path.join(ROOM_MEDIA_DIR, mm[2])); } catch (e) { /* đã mất thì bỏ qua */ } }
    }
    delete db.rooms[id];
    roomPresence.delete(id);
    const voice = roomVoice.get(id);
    roomVoice.delete(id);
    if (voice) for (const v of voice.values()) { try { v.res.end(); } catch (e) { /* đã đóng */ } }
    const set = roomClients.get(id);
    roomClients.delete(id);
    if (set) for (const client of set) { try { client.write('data: ' + JSON.stringify({ deleted: true }) + '\n\n'); client.end(); } catch (e) { /* đã đóng */ } }
    if (db.roomGrants) for (const k of Object.keys(db.roomGrants)) if (k.startsWith(id + '|')) delete db.roomGrants[k];
    save();
    return send(res, 200, { ok: true });
  }
  // ----- Tool chuyển ảnh sang PNG: tải ảnh từ link hộ trình duyệt (tránh lỗi CORS) -----
  if (m === 'GET' && p === '/api/img-proxy') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để tải ảnh từ link.');
    if (!rateOk(imgProxyHits, me, 30, 60000)) return fail(res, 429, 'Tải ảnh quá nhanh, chờ một phút rồi thử lại.');
    const raw = String(url.searchParams.get('url') || '').trim().slice(0, 2000);
    try {
      const out = await imgFetch(raw, 3);
      res.writeHead(200, { 'Content-Type': out.type, 'Content-Length': out.body.length, 'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff' });
      return res.end(out.body);
    } catch (e) {
      const msgs = { BAD_URL: 'Địa chỉ ảnh không hợp lệ.', NOT_IMAGE: 'Liên kết này không phải ảnh.', TOO_LARGE: 'Ảnh quá lớn (tối đa 25 MB).', TIMEOUT: 'Máy chủ ảnh phản hồi quá chậm, thử lại sau.', TOO_MANY_REDIRECTS: 'Liên kết chuyển hướng quá nhiều lần.' };
      let why = msgs[e.message] || 'Không tải được ảnh từ địa chỉ này.';
      if (/^HTTP_/.test(e.message)) why = 'Máy chủ ảnh trả về lỗi ' + e.message.slice(5) + '.';
      return fail(res, 422, why);
    }
  }
  // ----- Danh sách người trong phòng -----
  if (m === 'POST' && /^\/api\/rooms\/[\w-]+\/presence$/.test(p)) {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để hiện tên trong phòng.');
    const id = roomIdOf(p);
    if (!db.rooms[id]) return fail(res, 404, 'Không tìm thấy phòng.');
    if (!rateOk(presenceHits, me + ':' + id, 10, 60000)) return fail(res, 429, 'Gửi heartbeat quá nhanh.');
    if (!roomCanEnter(me, db.rooms[id])) return fail(res, 403, 'Bạn cần nhập mật khẩu phòng trước.');
    const cur = (roomPresence.get(id) || new Map()).get(me);
    if (!isAdmin(me) && db.rooms[id].capacity && !(cur && Date.now() - cur < PRESENCE_TTL) && roomFreshCount(id, me) >= db.rooms[id].capacity) return fail(res, 409, 'Phòng đã đủ ' + db.rooms[id].capacity + ' người.');
    await readBody(req, 1024);
    let mem = roomPresence.get(id);
    if (!mem) roomPresence.set(id, mem = new Map());
    const fresh = mem.has(me) && Date.now() - mem.get(me) < PRESENCE_TTL;
    mem.set(me, Date.now());
    if (!fresh) roomPush(id); // chỉ đẩy state khi có người mới vào, không đẩy theo từng heartbeat
    return send(res, 200, { ok: true });
  }
  // ----- Voice chat -----
  if (m === 'GET' && p === '/api/rooms/voice-config') {
    if (!authUser(req)) return fail(res, 401, 'Cần đăng nhập để dùng mic.');
    return send(res, 200, { iceServers: voiceIce(), max: VOICE_MAX });
  }
  if (m === 'POST' && /^\/api\/rooms\/[\w-]+\/voice\/ticket$/.test(p)) {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để dùng mic.');
    const id = roomIdOf(p);
    if (!db.rooms[id]) return fail(res, 404, 'Không tìm thấy phòng.');
    if (!roomCanEnter(me, db.rooms[id])) return fail(res, 403, 'Bạn cần nhập mật khẩu phòng trước.');
    if (!rateOk(voiceHits, me + ':t', 10, 60000)) return fail(res, 429, 'Bạn vào voice quá nhiều lần, chờ một phút rồi thử lại.');
    const watch = (await readBody(req, 1024)).watch === true;
    const mem = voiceMembers(id);
    if (!mem.has(me)) {
      if (watch && watchCount(mem) >= VOICE_WATCH_MAX) return fail(res, 409, 'Phòng đã đủ ' + VOICE_WATCH_MAX + ' người xem.');
      if (!watch && micCount(mem) >= VOICE_MAX) return fail(res, 409, 'Phòng voice đã đủ ' + VOICE_MAX + ' người.');
    }
    for (const [t, v] of voiceTickets) if (v.exp < Date.now()) voiceTickets.delete(t);
    const ticket = crypto.randomBytes(24).toString('base64url');
    voiceTickets.set(ticket, { user: me, room: id, exp: Date.now() + 30000, watch });
    return send(res, 200, { ticket });
  }
  if (m === 'GET' && /^\/api\/rooms\/[\w-]+\/voice\/events$/.test(p)) {
    const id = roomIdOf(p);
    if (!db.rooms[id]) return fail(res, 404, 'Không tìm thấy phòng.');
    const code = url.searchParams.get('ticket') || '', tk = voiceTickets.get(code);
    voiceTickets.delete(code); // vé chỉ dùng được một lần
    if (!tk || tk.room !== id || tk.exp < Date.now()) return fail(res, 403, 'Vé voice không hợp lệ hoặc đã hết hạn.');
    const me = tk.user;
    if (!db.users[me] || db.users[me].banned) return fail(res, 403, 'Tài khoản này không dùng được voice.');
    let mem = roomVoice.get(id);
    if (!mem) roomVoice.set(id, mem = new Map());
    const old = mem.get(me);
    if (old) { mem.delete(me); try { old.res.end(); } catch (e) { /* đã đóng */ } } // mở voice ở tab mới thì tab cũ bị ngắt
    const watch = !!tk.watch;
    if (!watch && micCount(mem) >= VOICE_MAX) return fail(res, 409, 'Phòng voice đã đủ ' + VOICE_MAX + ' người.');
    if (watch && watchCount(mem) >= VOICE_WATCH_MAX) return fail(res, 409, 'Phòng đã đủ ' + VOICE_WATCH_MAX + ' người xem.');
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
    const peers = [...mem.keys()]; // người mới vào sẽ chủ động gọi từng người đang có mặt, nên không bao giờ hai bên gọi nhau cùng lúc
    const entry = { res, muted: false, watch };
    mem.set(me, entry);
    res.write('data: ' + JSON.stringify({ type: 'hello', me, peers }) + '\n\n');
    roomPush(id);
    const hb = setInterval(() => res.write(': ping\n\n'), 25000);
    req.on('close', () => {
      clearInterval(hb);
      const cur = roomVoice.get(id);
      if (!cur || cur.get(me) !== entry) return;
      cur.delete(me);
      if (!cur.size) roomVoice.delete(id);
      voiceSend(id, null, { type: 'leave', user: me });
      roomPush(id);
    });
    return;
  }
  if (m === 'POST' && /^\/api\/rooms\/[\w-]+\/voice\/signal$/.test(p)) {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để dùng mic.');
    const id = roomIdOf(p), mem = roomVoice.get(id);
    if (!mem || !mem.has(me)) return fail(res, 403, 'Bạn chưa vào voice của phòng này.');
    if (!rateOk(voiceHits, me + ':s', 60, 10000)) return fail(res, 429, 'Gửi tín hiệu voice quá nhanh.');
    const b = await readBody(req, 64 * 1024);
    const to = key(b.to), d = b.data;
    if (!to || to === me || !mem.has(to)) return fail(res, 404, 'Người này không còn trong voice.');
    if (!d || typeof d !== 'object' || !['offer', 'answer'].includes(d.type) || typeof d.sdp !== 'string' || d.sdp.length > 20000) return fail(res, 400, 'Tín hiệu voice không hợp lệ.');
    voiceSend(id, to, { type: 'signal', from: me, data: { type: d.type, sdp: d.sdp } });
    return send(res, 200, { ok: true });
  }
  if (m === 'POST' && /^\/api\/rooms\/[\w-]+\/voice\/state$/.test(p)) {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để dùng mic.');
    const id = roomIdOf(p), mem = roomVoice.get(id);
    if (!mem || !mem.has(me)) return fail(res, 403, 'Bạn chưa vào voice của phòng này.');
    if (!rateOk(voiceHits, me + ':m', 20, 10000)) return fail(res, 429, 'Bạn bật tắt mic quá nhanh.');
    const b = await readBody(req, 1024);
    mem.get(me).muted = b.muted === true;
    roomPush(id);
    return send(res, 200, { ok: true });
  }
  if (m === 'GET' && p === '/api/tasks') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để xem nhiệm vụ.');
    const st = taskState(me);
    return send(res, 200, { day: st.day, earned: st.earned, cap: TASK_DAILY_CAP, done: st.done, xu: TASK_XU });
  }
  if (m === 'POST' && p === '/api/tasks/claim') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để nhận xu.');
    const b = await readBody(req);
    if (b.id === 'post') return fail(res, 400, 'Nhiệm vụ đăng bài được tính tự động khi bạn đăng bài.');
    const r = taskAward(me, String(b.id || ''));
    if (!r.ok) return fail(res, 400, r.error);
    return send(res, 200, { ok: true, xu: r.xu, balance: xuBalance(me) });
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
    taskAward(me, 'post');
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
    const raw = (url.searchParams.get('q') || '').trim().slice(0, 300);
    // Người dùng dán link YouTube: trả về đúng video đó, không tìm theo từ khóa
    if (ytLooksLikeLink(raw)) {
      const vid = ytVideoId(raw);
      if (!vid) {
        const pl = ytPlaylistId(raw);
        if (!pl) return fail(res, 400, ytLinkError(raw));
        const pc = ytCache.get('p:' + pl);
        if (pc && Date.now() - pc.t < YT_CACHE_MS) return send(res, 200, { items: pc.items, fromLink: true, playlist: true, title: pc.title });
        const pi = await ytPlaylistInfo(pl);
        if (pi.error) return fail(res, pi.code || 502, pi.error);
        ytCache.set('p:' + pl, { t: Date.now(), items: pi.items, title: pi.title });
        if (ytCache.size > 200) ytCache.delete(ytCache.keys().next().value);
        return send(res, 200, { items: pi.items, fromLink: true, playlist: true, title: pi.title });
      }
      const lk = ytCache.get('v:' + vid);
      if (lk && Date.now() - lk.t < YT_CACHE_MS) return send(res, 200, { items: lk.items, fromLink: true });
      const info = await ytVideoInfo(vid);
      if (info.error) return fail(res, info.code || 502, info.error);
      ytCache.set('v:' + vid, { t: Date.now(), items: [info.item] });
      if (ytCache.size > 200) ytCache.delete(ytCache.keys().next().value);
      return send(res, 200, { items: [info.item], fromLink: true });
    }
    const q = raw.slice(0, 100);
    if (q.length < 2) return fail(res, 400, 'Nhập ít nhất 2 ký tự.');
    if (!YT_KEY) return fail(res, 503, 'Máy chủ chưa cấu hình khóa YouTube (YOUTUBE_API_KEY).');

    const kind = url.searchParams.get('kind') === 'movie' ? 'movie' : 'music';
    const cacheKey = kind + ':' + q.toLowerCase();
    const hit = ytCache.get(cacheKey);
    if (hit && Date.now() - hit.t < YT_CACHE_MS) return send(res, 200, { items: hit.items });

    // videoEmbeddable=true: chỉ lấy video cho phép nhúng, nên mọi kết quả đều phát được
    const params = new URLSearchParams({
      part: 'snippet',
      type: 'video',
      videoEmbeddable: 'true',
      maxResults: '12',
      q,
      key: YT_KEY,
    });
    let data;
    try {
      if (kind === 'movie') params.set('videoDuration', 'long'); // tab Phim: chỉ video dài hơn 20 phút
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
    db.posts.forEach(x => { x.votes = x.votes.filter(u => u !== me); });
    purgeLaunch(me);
    save();
    return send(res, 200, { ok: true });
  }

  // Nhập giftcode: kiểm tra trên máy chủ và cộng xu thẳng vào ví
  if (m === 'POST' && p === '/api/xu/redeem') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Hãy đăng nhập để nhập giftcode.');
    if (giftBlocked(me)) return fail(res, 429, 'Nhập sai quá nhiều lần. Chờ một phút rồi thử lại.');
    const b = await readBody(req);
    const code = String(b.code ?? '').trim().toUpperCase().replace(/\s+/g, '');
    if (!/^[A-Z0-9-]{4,32}$/.test(code)) { giftFailed(me); return fail(res, 400, 'Mã không hợp lệ. Chỉ gồm chữ, số và dấu gạch ngang.'); }
    const h = crypto.createHash('sha256').update('dtwc:' + code).digest('hex');
    const g = loadGifts().find(x => x && x.h === h);
    if (!g || g.on === false) { giftFailed(me); return fail(res, 404, 'Mã không tồn tại hoặc đã bị tắt.'); }
    if (g.exp && new Date().toISOString().slice(0, 10) > g.exp) return fail(res, 400, 'Mã đã hết hạn.');
    db.xu.gifts = db.xu.gifts || {};
    db.xu.gifts.used = db.xu.gifts.used || {};
    db.xu.gifts.count = db.xu.gifts.count || {};
    const used = db.xu.gifts.used[me] || (db.xu.gifts.used[me] = []);
    if (used.includes(h)) return fail(res, 400, 'Tài khoản này đã dùng mã này rồi.');
    if (g.max && (db.xu.gifts.count[h] || 0) >= g.max) return fail(res, 400, 'Mã đã hết lượt sử dụng.');
    const xu = Math.max(0, Math.min(1000000, Math.round(Number(g.xu) || 0)));
    if (!xu) return fail(res, 400, 'Mã này chưa được cấu hình số xu.');
    used.push(h);
    db.xu.gifts.count[h] = (db.xu.gifts.count[h] || 0) + 1;
    xuAdd(me, xu, 'Giftcode ' + code);
    save();
    return send(res, 200, { ok: true, xu, balance: xuBalance(me), note: clean(g.note, 60) });
  }

  // Quản trị: cộng/trừ xu cho một thành viên, hoặc cộng cho tất cả thành viên
  if (m === 'POST' && p === '/api/admin/xu/grant') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.');
    const b = await readBody(req);
    const amount = Math.round(Number(b.amount));
    if (!Number.isFinite(amount) || amount === 0 || Math.abs(amount) > 1000000) return fail(res, 400, 'Số xu không hợp lệ (khác 0, tối đa 1.000.000).');
    const reason = clean(b.reason, 120) || (amount > 0 ? 'Quản trị viên cộng xu' : 'Quản trị viên trừ xu');
    if (b.all === true) {
      if (amount < 0) return fail(res, 400, 'Chỉ cộng xu được cho tất cả thành viên, không trừ hàng loạt.');
      const names = Object.keys(db.users).filter(k => !db.users[k].banned);
      names.forEach(k => xuAdd(k, amount, reason));
      save();
      return send(res, 200, { ok: true, all: true, delta: amount, count: names.length });
    }
    const k = key(b.username);
    if (!k || !db.users[k]) return fail(res, 404, 'Không tìm thấy thành viên này.');
    if (amount < 0 && xuBalance(k) + amount < 0) return fail(res, 400, `Tài khoản này chỉ còn ${xuBalance(k)} xu, không trừ được ${-amount} xu.`);
    xuAdd(k, amount, reason);
    save();
    return send(res, 200, { ok: true, delta: amount, username: k, balance: xuBalance(k) });
  }

  if (m === 'GET' && p === '/api/admin/health') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên mới xem được.');
    const on = v => !!(v && String(v).trim());
    return send(res, 200, {
      uptimeMin: Math.round(process.uptime() / 60),
      memMB: Math.round(process.memoryUsage().rss / 1048576),
      storage: on(process.env.MONGO_URI) ? 'MongoDB' : 'File cục bộ (tạm)',
      services: [
        ['Gửi email (Resend)', on(process.env.RESEND_API_KEY)],
        ['Gửi email (Brevo)', on(process.env.BREVO_API_KEY)],
        ['Tìm nhạc YouTube', on(process.env.YOUTUBE_API_KEY)],
        ['Trợ lý code (Anthropic)', on(process.env.ANTHROPIC_API_KEY)],
        ['Đăng nhập Google', on(process.env.GOOGLE_CLIENT_ID) && on(process.env.GOOGLE_CLIENT_SECRET)],
        ['Chống bot Turnstile', on(process.env.TURNSTILE_SECRET)],
        ['Shield chống tấn công', typeof SHIELD_ON !== 'undefined' && !!SHIELD_ON],
      ],
    });
  }
  if (m === 'POST' && p === '/api/client-error') {
    try { addClientError(clientIP(req), await readBody(req, 4000) || {}); } catch (e) {}
    return send(res, 200, { ok: true });
  }
  if (p === '/api/admin/errors' && (m === 'GET' || m === 'POST')) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên mới xem được.');
    if (m === 'POST') { db.clientErrors = []; save(); }
    return send(res, 200, { items: db.clientErrors || [] });
  }
  if (m === 'GET' && p === '/api/admin/overview') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên mới xem được.');
    return send(res, 200, {
      users: Object.entries(db.users).map(([k, u]) => ({ username: k, created: u.created, banned: !!u.banned, admin: isAdmin(k), email: u.email || '' })).sort((a, b) => b.created - a.created).slice(0, 200),
      posts: db.posts.slice(0, 100).map(x => ({ id: x.id, author: x.author, tool: x.tool, text: x.text, created: x.created, votes: x.votes.length })),
      counts: { users: Object.keys(db.users).length, posts: db.posts.length, visits: (db.stats && db.stats.visits) || 0 },
    });
  }

  // Quản lý thành viên (trang Website Control): danh sách có lọc và phân trang, hồ sơ chi tiết của một người
  if (m === 'GET' && p === '/api/admin/members') {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên mới xem được.');
    const q = clean(url.searchParams.get('q') || '', 60).toLowerCase();
    const f = url.searchParams.get('filter') || 'all';
    const limit = Math.min(200, Math.max(1, parseInt(url.searchParams.get('limit') || '50', 10) || 50));
    const offset = Math.max(0, parseInt(url.searchParams.get('offset') || '0', 10) || 0);
    const posts = postCountMap();
    const rows = Object.keys(db.users).map(k => memberRow(k, posts));
    const hits = rows
      .filter(r => (f === 'active' ? !r.banned : f === 'banned' ? r.banned : f === 'admin' ? r.admin : true))
      .filter(r => !q || [r.username, r.email, r.name].some(x => x.toLowerCase().includes(q)))
      .sort((a, b) => b.created - a.created);
    return send(res, 200, {
      items: hits.slice(offset, offset + limit),
      total: hits.length,
      counts: { total: rows.length, banned: rows.filter(r => r.banned).length, admins: rows.filter(r => r.admin).length },
    });
  }
  // Cấp hoặc gỡ quyền quản trị: chỉ quản trị viên cấu hình trên máy chủ làm được; quyền này không tự đổi được cho người cấu hình trên máy chủ
  const madm = p.match(/^\/api\/admin\/members\/([A-Za-z0-9_.\-]{1,40})\/admin$/);
  if (m === 'POST' && madm) {
    const me = authUser(req);
    if (!me || !isRootAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên cấu hình trên máy chủ mới cấp hoặc gỡ quyền quản trị.');
    const b = await readBody(req);
    const k = key(madm[1]);
    const u = db.users[k];
    if (!u) return fail(res, 404, 'Không tìm thấy thành viên này.');
    if (isRootAdmin(k)) return fail(res, 400, 'Quản trị viên này được cấu hình trên máy chủ, không đổi được ở đây.');
    const on = b.admin === true;
    if (on && u.banned) return fail(res, 400, 'Hãy mở khóa tài khoản trước khi cấp quyền quản trị.');
    if (on) u.adminGranted = true; else delete u.adminGranted;
    save();
    return send(res, 200, { ok: true, username: k, admin: isAdmin(k) });
  }
  const mdet = p.match(/^\/api\/admin\/members\/([A-Za-z0-9_.\-]{1,40})$/);
  if (m === 'GET' && mdet) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên mới xem được.');
    const k = key(mdet[1]);
    if (!db.users[k]) return fail(res, 404, 'Không tìm thấy thành viên này.');
    const w = db.xu.wallets[k] || { xu: 0, ledger: [] };
    return send(res, 200, {
      member: memberRow(k, postCountMap()),
      viewerRoot: isRootAdmin(me),
      ledger: (w.ledger || []).slice(0, 20),
      posts: db.posts.filter(x => x.author === k).slice(0, 10).map(x => ({
        id: x.id, tool: x.tool || '', text: String(x.text || '').slice(0, 200), created: x.created, votes: (x.votes || []).length,
      })),
      allRoles: roleList().map(r => ({ id: r.id, name: r.name, color: r.color, icon: r.icon })),
      allBadges: badgeList().map(b => ({ id: b.id, name: b.name, color: b.color, icon: b.icon })),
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

  if (m === 'POST' && p === '/api/visit') {
    if (limited(req, res)) return;
    db.stats = db.stats || { visits: 0 };
    db.stats.visits = (db.stats.visits || 0) + 1;
    db.stats.daily = db.stats.daily || {};
    const dk = statDay(Date.now());
    db.stats.daily[dk] = (db.stats.daily[dk] || 0) + 1;
    Object.keys(db.stats.daily).sort().slice(0, -120).forEach(k => delete db.stats.daily[k]); // giữ 120 ngày gần nhất
    save();
    return send(res, 200, { visits: db.stats.visits });
  }

  // Số liệu tổng hợp 30 ngày gần nhất (không chứa thông tin cá nhân): lượt truy cập, thành viên mới, bài góp ý, tool được duyệt
  if (m === 'GET' && p === '/api/analytics') {
    const days = [];
    for (let i = 29; i >= 0; i--) days.push(statDay(Date.now() - i * 864e5));
    const idx = Object.fromEntries(days.map((d, i) => [d, i]));
    const zero = () => days.map(() => 0);
    const visits = days.map(d => (db.stats && db.stats.daily && db.stats.daily[d]) || 0), users = zero(), posts = zero(), tools = zero();
    Object.values(db.users).forEach(u => { const i = idx[statDay(u.created || 0)]; if (i !== undefined) users[i]++; });
    db.posts.forEach(x => { const i = idx[statDay(x.created || 0)]; if (i !== undefined) posts[i]++; });
    db.launch.items.filter(x => x.status === 'approved').forEach(x => { const i = idx[statDay(x.decidedAt || x.created || 0)]; if (i !== undefined) tools[i]++; });
    const cats = {};
    db.posts.forEach(x => { cats[x.category] = (cats[x.category] || 0) + 1; });
    const sum = a => a.reduce((n, v) => n + v, 0);
    return send(res, 200, {
      days, visits, users, posts, tools, cats,
      totals: { visits: (db.stats && db.stats.visits) || 0, users: Object.keys(db.users).length, posts: db.posts.length, tools: db.launch.items.filter(i => i.status === 'approved').length },
      last30: { visits: sum(visits), users: sum(users), posts: sum(posts), tools: sum(tools) },
      note: 'Lượt truy cập theo ngày chỉ được ghi từ khi bật tính năng này.',
    }), true;
  }
  if (m === 'GET' && p === '/api/stats') {
    return send(res, 200, { visits: (db.stats && db.stats.visits) || 0, users: Object.keys(db.users).length, posts: db.posts.length, tools: db.launch.items.filter(i => i.status === 'approved').length });
  }

  // Chat chung: cần đăng nhập để xem và gửi; mỗi người tối đa 5 tin trong 10 giây
  if (m === 'GET' && p === '/api/chat') {
    // Chat chung đọc được cả khi chưa đăng nhập; gửi tin nhắn vẫn cần đăng nhập
    return send(res, 200, { maxFile: CHAT_FILE_MAX, messages: db.chat.slice(-100).map(x => ({ id: x.id, author: x.author, text: x.text, t: x.t, frame: chatStyleOf(x.author, 'frame'), txt: chatStyleOf(x.author, 'text'), file: x.file ? { id: x.file.id, name: x.file.name, size: x.file.size, img: x.file.img || '' } : undefined })) });
  }
  if (m === 'POST' && p === '/api/chat') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để gửi tin nhắn.');
    const b = await readBody(req);
    const text = clean(b.text, 300);
    if (!text) return fail(res, 400, 'Nhập nội dung tin nhắn.');
    if (!rateOk(chatHits, me, 5, 10000)) return fail(res, 429, 'Bạn gửi quá nhanh, chờ vài giây rồi thử lại.');
    const msg = { id: crypto.randomBytes(6).toString('hex'), author: me, text, t: Date.now() };
    db.chat.push(msg);
    trimChat();
    save();
    return send(res, 201, msg);
  }
  // Gửi file: gửi thẳng nội dung file (không phải JSON), tên file nằm ở header X-File-Name. File được ghi thẳng ra đĩa nên không tốn RAM.
  if (m === 'POST' && p === '/api/chat/upload') {
    const me = authUser(req);
    const stop = (code, msgText) => { res.on('finish', () => req.destroy()); return fail(res, code, msgText); };
    if (!me) return stop(401, 'Cần đăng nhập để gửi file.');
    if (!rateOk(chatFileHits, me, 3, 60000)) return stop(429, 'Bạn gửi file quá nhanh, chờ một phút rồi thử lại.');
    const len = Number(req.headers['content-length']);
    if (!Number.isFinite(len) || len <= 0) return stop(400, 'File trống hoặc thiếu thông tin dung lượng.');
    if (CHAT_FILE_MAX && len > CHAT_FILE_MAX) return stop(413, 'File quá lớn. Tối đa ' + Math.round(CHAT_FILE_MAX / 1048576) + ' MB mỗi file.');
    const name = chatFileName(req.headers['x-file-name']);
    const id = crypto.randomBytes(16).toString('hex');
    const tmp = path.join(CHAT_FILE_DIR, id + '.part'), dest = path.join(CHAT_FILE_DIR, id);
    let size = 0;
    try {
      fs.mkdirSync(CHAT_FILE_DIR, { recursive: true });
      await new Promise((ok, bad) => {
        const ws = fs.createWriteStream(tmp);
        req.on('data', c => {
          size += c.length;
          if (CHAT_FILE_MAX && size > CHAT_FILE_MAX) { bad(new Error('TOO_LARGE')); req.destroy(); ws.destroy(); }
        });
        req.on('aborted', () => { bad(new Error('ABORTED')); ws.destroy(); });
        req.on('error', bad);
        ws.on('error', bad);
        ws.on('finish', ok);
        req.pipe(ws);
      });
      if (!size) throw new Error('EMPTY');
      fs.renameSync(tmp, dest);
    } catch (e) {
      try { fs.unlinkSync(tmp); } catch (x) { /* chưa có file tạm thì bỏ qua */ }
      if (res.writableEnded || res.destroyed) return;
      if (e.message === 'TOO_LARGE') return fail(res, 413, 'File quá lớn.');
      if (e.message === 'EMPTY') return fail(res, 400, 'File trống.');
      console.error('Lỗi nhận file chat:', e.message);
      return fail(res, e.code === 'ENOSPC' ? 507 : 500, e.code === 'ENOSPC' ? 'Máy chủ hết dung lượng lưu trữ.' : 'Không nhận được file, hãy thử lại.');
    }
    const msg = { id: crypto.randomBytes(6).toString('hex'), author: me, text: '', t: Date.now(), file: { id, name, size, img: chatImgType(dest) } };
    db.chat.push(msg);
    trimChat();
    save();
    return send(res, 201, { ok: true });
  }
  // Tải file hoặc xem ảnh trong chat. Địa chỉ chứa mã ngẫu nhiên 32 ký tự; file thường luôn bị buộc tải xuống, không bao giờ chạy trên trang.
  const chatFile = p.match(CHAT_FILE_RE);
  if (m === 'GET' && chatFile) {
    const msg = db.chat.find(x => x.file && x.file.id === chatFile[1]);
    if (!msg) return fail(res, 404, 'Không tìm thấy file.');
    const full = path.join(CHAT_FILE_DIR, chatFile[1]);
    fs.stat(full, (err, st) => {
      if (err || !st.isFile()) return fail(res, 404, 'File không còn trên máy chủ.');
      const f = msg.file, inline = /^image\/(png|jpeg|gif|webp)$/.test(f.img || '');
      res.writeHead(200, {
        'Content-Type': inline ? f.img : 'application/octet-stream',
        'Content-Length': st.size,
        'Content-Disposition': (inline ? 'inline' : 'attachment') + "; filename*=UTF-8''" + encodeURIComponent(f.name).replace(/['()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase()),
        'Cache-Control': 'private, max-age=3600',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; sandbox",
      });
      const rs = fs.createReadStream(full);
      rs.on('error', () => res.destroy());
      rs.pipe(res);
    });
    return;
  }
  const chatDel = p.match(/^\/api\/admin\/chat\/([a-f0-9]{12})$/);
  if (m === 'DELETE' && chatDel) {
    const me = authUser(req);
    if (!me || !canMod(me, 'chat')) return fail(res, 403, 'Bạn không có quyền xóa tin nhắn.');
    const before = db.chat.length;
    db.chat.filter(x => x.id === chatDel[1]).forEach(removeChatFile);
    db.chat = db.chat.filter(x => x.id !== chatDel[1]);
    if (db.chat.length === before) return fail(res, 404, 'Không tìm thấy tin nhắn.');
    save();
    return send(res, 200, { ok: true });
  }

  // Thông báo: tool được nhận thanh toán, được duyệt hoặc bị từ chối
  if (m === 'GET' && p === '/api/notifications') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập.');
    const seen = db.users[me].seenAt || 0;
    const events = [];
    db.launch.items.filter(i => i.owner === me).forEach(i => {
      if (i.paidAt) events.push({ title: 'Đã nhận thanh toán', text: `Tool "${i.name}" đã nhận phí, đang chờ duyệt.`, time: i.paidAt });
      if (i.decidedAt && i.status === 'approved') events.push({ title: 'Tool đã được duyệt', text: `"${i.name}" đã hiển thị trong Tool Online.`, time: i.decidedAt });
      if (i.decidedAt && i.status === 'rejected') events.push({ title: 'Tool chưa được duyệt', text: `"${i.name}"${i.reason ? ': ' + i.reason : '.'}`, time: i.decidedAt });
    });
    db.launch.comments.filter(c => c.author !== me).forEach(c => {
      const it = db.launch.items.find(i => i.id === c.item && i.owner === me);
      if (it) events.push({ title: 'Bình luận mới', text: `@${c.author} bình luận trên "${it.name}": ${c.text.slice(0, 80)}`, time: c.created });
    });
    ticketList().filter(t => t.owner === me).forEach(t => {
      const last = t.msgs.slice().reverse().find(x => x.admin);
      if (last) events.push({ title: 'Ticket có phản hồi', text: `"${t.subject}": ${last.text.slice(0, 80)}`, time: last.t });
    });
    const items = events.sort((a, b) => b.time - a.time).slice(0, 30).map(n => ({ ...n, read: n.time <= seen }));
    return send(res, 200, { unread: items.filter(n => !n.read).length, items });
  }
  if (m === 'POST' && p === '/api/notifications/read') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập.');
    db.users[me].seenAt = Date.now();
    save();
    return send(res, 200, { ok: true });
  }
  // Shop DT: xem danh sách, mua và trang bị viền ảnh đại diện
  if (m === 'GET' && p === '/api/shop') {
    const me = authUser(req);
    if (!me) return send(res, 200, { items: shopCatalog().map(d => ({ id: d.id, name: d.name, xu: d.xu, owned: false, equipped: false })), balance: 0, equipped: '', nitro: nitroInfo(null) });
    return send(res, 200, shopState(me));
  }
  if (m === 'POST' && p === '/api/shop/nitro') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Đăng nhập để mua Nitro Booster.');
    const b = await readBody(req);
    const plan = nitroPlans().find(x => x.id === b.plan) || nitroPlans()[0];
    const wasTier = nitroTierOf(me);
    if (!xuSpend(me, plan.xu, 'Mua ' + plan.name)) return fail(res, 402, `Không đủ xu: cần ${plan.xu} xu, bạn đang có ${xuBalance(me)} xu.`);
    db.users[me].nitroUntil = Math.max(Date.now(), db.users[me].nitroUntil || 0) + plan.days * 86400000;
    db.users[me].nitroTier = Math.max(wasTier, plan.tier);
    save();
    return send(res, 200, shopState(me));
  }
  if (m === 'POST' && p === '/api/nitro/style') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Đăng nhập để chọn khung chat.');
    if (!nitroActive(me)) return fail(res, 403, 'Cần Nitro Booster còn hiệu lực để dùng khung chat và kiểu chữ.');
    const b = await readBody(req);
    const kind = b.kind === 'frame' || b.kind === 'text' ? b.kind : '';
    if (!kind) return fail(res, 400, 'Loại không hợp lệ.');
    const list = kind === 'frame' ? CHAT_FRAMES : CHAT_TEXTS;
    const id = String(b.id || '');
    if (id) {
      const it = list.find(x => x[0] === id);
      if (!it) return fail(res, 404, 'Không tìm thấy mục này.');
      if (it[2] > nitroTierOf(me)) return fail(res, 403, `Cần gói Nitro ${NITRO_TIER_NAME[it[2]]} trở lên để dùng mục này.`);
    }
    db.users[me].chatStyle = { ...(db.users[me].chatStyle || {}), [kind]: id };
    save();
    return send(res, 200, shopState(me));
  }
  if (m === 'POST' && p === '/api/shop/buy') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Đăng nhập để mua hiệu ứng.');
    const b = await readBody(req);
    const d = shopCatalog().find(x => x.id === String(b.id ?? ''));
    if (!d) return fail(res, 404, 'Không có hiệu ứng này.');
    if (shopOwned(me).includes(d.id)) return fail(res, 400, 'Bạn đã sở hữu hiệu ứng này.');
    if (!xuSpend(me, d.xu, 'Mua hiệu ứng: ' + d.name)) return fail(res, 402, `Không đủ xu: cần ${d.xu} xu, bạn đang có ${xuBalance(me)} xu. Nạp thêm xu để mua.`);
    shopOwned(me).push(d.id);
    db.users[me].deco = d.id;
    save();
    return send(res, 200, shopState(me));
  }
  if (m === 'POST' && p === '/api/shop/equip') {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Đăng nhập trước.');
    const b = await readBody(req);
    const id = String(b.id ?? '');
    if (id && !shopOwned(me).includes(id)) return fail(res, 403, 'Bạn chưa sở hữu hiệu ứng này.');
    db.users[me].deco = id;
    save();
    return send(res, 200, shopState(me));
  }
  // Ảnh đại diện công khai, dùng trong thẻ <img>: /api/avatar/ten?v=... (giải mã từ dữ liệu đã lưu)
  const avGet = p.match(/^\/api\/avatar\/([A-Za-z0-9_.-]{3,24})$/);
  if (m === 'GET' && avGet) {
    const u = db.users[key(avGet[1])];
    const mm = u && u.profile && u.profile.avatar ? /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(u.profile.avatar) : null;
    if (!mm) { res.writeHead(404); return res.end(); }
    const buf = Buffer.from(mm[2], 'base64');
    res.writeHead(200, { 'Content-Type': mm[1], 'Content-Length': buf.length, 'Cache-Control': 'public, max-age=86400' });
    return res.end(buf);
  }
  // Quản trị Shop DT: xem, thêm viền, sửa giá, đổi ảnh và xóa viền (chỉ quản trị viên)
  if (p === '/api/admin/shop' || p.startsWith('/api/admin/shop/')) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.');
    const cat = shopCatalog();
    const view = d => ({ id: d.id, name: d.name, xu: d.xu, custom: !!d.img });
    if (m === 'GET' && p === '/api/admin/shop') return send(res, 200, { items: cat.map(view) });
    const b = await readBody(req, 1024 * 1024);
    const name = clean(b.name, 40), xu = Math.round(Number(b.xu));
    const priceOk = Number.isFinite(xu) && xu >= 20 && xu <= 100000;
    const imgOk = typeof b.img === 'string' && b.img.length <= 560 * 1024 && /^data:image\/(png|webp);base64,[A-Za-z0-9+/=]+$/.test(b.img);
    if (m === 'POST' && p === '/api/admin/shop') {
      if (!name) return fail(res, 400, 'Nhập tên viền.');
      if (!priceOk) return fail(res, 400, 'Giá tối thiểu 20 xu, tối đa 100.000 xu.');
      if (!imgOk) return fail(res, 400, 'Cần ảnh PNG hoặc WebP trong suốt, tối đa 400 KB.');
      cat.push({ id: 'd' + crypto.randomBytes(4).toString('hex'), name, xu, img: b.img, created: Date.now() });
      save();
      return send(res, 201, { items: cat.map(view) });
    }
    const mm = p.match(/^\/api\/admin\/shop\/([a-z0-9_]{2,40})$/);
    const it = mm && cat.find(x => x.id === mm[1]);
    if (!it) return fail(res, 404, 'Không tìm thấy viền này.');
    if (m === 'PUT') {
      if (b.name !== undefined) { if (!name) return fail(res, 400, 'Nhập tên viền.'); it.name = name; }
      if (b.xu !== undefined) { if (!priceOk) return fail(res, 400, 'Giá tối thiểu 20 xu, tối đa 100.000 xu.'); it.xu = xu; }
      if (b.img) { if (!imgOk) return fail(res, 400, 'Cần ảnh PNG hoặc WebP trong suốt, tối đa 400 KB.'); it.img = b.img; }
      save();
      return send(res, 200, { items: cat.map(view) });
    }
    if (m === 'DELETE') {
      Object.keys(db.users).forEach(u => {
        const owned = db.shop.owned[u] || [];
        if (!owned.includes(it.id)) return;
        db.shop.owned[u] = owned.filter(x => x !== it.id);
        xuAdd(u, it.xu, 'Hoàn xu: viền "' + it.name + '" đã được gỡ khỏi Shop DT');
        if (db.users[u].deco === it.id) db.users[u].deco = '';
      });
      db.shop.catalog = cat.filter(x => x !== it);
      save();
      return send(res, 200, { items: db.shop.catalog.map(view) });
    }
    return fail(res, 405, 'Không hỗ trợ thao tác này.');
  }
  // Quản trị vai trò: tạo, sửa, xóa và gắn hoặc gỡ vai trò cho thành viên (chỉ quản trị viên)
  if (p === '/api/admin/roles' || p.startsWith('/api/admin/roles/')) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.');
    const roles = roleList();
    const view = () => ({ roles: roles.map(r => ({ id: r.id, name: r.name, color: r.color, icon: r.icon, perms: r.perms || [], members: Object.keys(db.users).filter(u => ((db.users[u].roles) || []).includes(r.id)) })) });
    if (m === 'GET' && p === '/api/admin/roles') return send(res, 200, view());
    const b = await readBody(req);
    const name = clean(b.name, 30), icon = clean(b.icon, 4), color = String(b.color ?? '');
    const colorOk = /^#[0-9a-fA-F]{6}$/.test(color);
    if (m === 'POST' && p === '/api/admin/roles') {
      if (!name) return fail(res, 400, 'Nhập tên vai trò.');
      if (!colorOk) return fail(res, 400, 'Chọn màu cho vai trò.');
      roles.push({ id: 'r' + crypto.randomBytes(4).toString('hex'), name, color, icon, perms: permsOf(b.perms), created: Date.now() });
      save();
      return send(res, 201, view());
    }
    const mm = p.match(/^\/api\/admin\/roles\/([a-z0-9]{2,20})(?:\/(members)(?:\/([A-Za-z0-9_.-]{3,24}))?)?$/);
    const role = mm && roles.find(r => r.id === mm[1]);
    if (!role) return fail(res, 404, 'Không tìm thấy vai trò này.');
    if (!mm[2]) {
      if (m === 'PUT') {
        if (!name) return fail(res, 400, 'Nhập tên vai trò.');
        if (!colorOk) return fail(res, 400, 'Chọn màu cho vai trò.');
        Object.assign(role, { name, color, icon, perms: permsOf(b.perms) });
        save();
        return send(res, 200, view());
      }
      if (m === 'DELETE') {
        Object.values(db.users).forEach(u => { if (u.roles) u.roles = u.roles.filter(x => x !== role.id); });
        db.roles = roles.filter(r => r !== role);
        save();
        return send(res, 200, view());
      }
      return fail(res, 405, 'Không hỗ trợ thao tác này.');
    }
    if (m === 'POST' && !mm[3]) {
      const u = key(b.username);
      if (!db.users[u]) return fail(res, 404, 'Không tìm thấy thành viên này.');
      db.users[u].roles = db.users[u].roles || [];
      if (!db.users[u].roles.includes(role.id)) db.users[u].roles.push(role.id);
      save();
      return send(res, 200, view());
    }
    if (m === 'DELETE' && mm[3]) {
      const u = key(mm[3]);
      if (db.users[u] && db.users[u].roles) db.users[u].roles = db.users[u].roles.filter(x => x !== role.id);
      save();
      return send(res, 200, view());
    }
    return fail(res, 405, 'Không hỗ trợ thao tác này.');
  }
  // Ticket hỗ trợ: người dùng gửi, xem và trả lời ticket của mình; quản trị viên xử lý tất cả ticket
  if (p === '/api/tickets' || p.startsWith('/api/tickets/') || p === '/api/admin/tickets' || p.startsWith('/api/admin/tickets/')) {
    const me = authUser(req);
    if (!me) return fail(res, 401, 'Cần đăng nhập để dùng hỗ trợ.');
    const adminRoute = p.startsWith('/api/admin/');
    if (adminRoute && !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.');
    const tickets = ticketList();
    const byNew = (a, b) => b.updated - a.updated;
    if (m === 'GET' && p === '/api/admin/tickets') {
      const all = tickets.slice().sort(byNew);
      return send(res, 200, { tickets: all.slice(0, 300).map(t => ticketOut(t, true, true)), open: tickets.filter(t => t.status === 'open').length });
    }
    if (m === 'GET' && p === '/api/tickets') {
      const mine = tickets.filter(t => t.owner === me).sort(byNew);
      return send(res, 200, { tickets: mine.map(t => ticketOut(t, false, false)), unread: mine.filter(t => t.ua).length });
    }
    if (m === 'POST' && p === '/api/tickets') {
      const b = await readBody(req);
      const subject = clean(b.subject, 80), text = clean(b.text, 2000);
      const category = TK_CATS.includes(b.category) ? b.category : 'other';
      if (!subject) return fail(res, 400, 'Nhập tiêu đề ticket.');
      if (!text) return fail(res, 400, 'Nhập nội dung cần hỗ trợ.');
      if (tickets.filter(t => t.owner === me && t.status !== 'closed').length >= 5) return fail(res, 400, 'Bạn đang có 5 ticket chưa đóng. Hãy đóng bớt ticket cũ trước khi gửi ticket mới.');
      if (!rateOk(ticketHits, me, 3, 600000)) return fail(res, 429, 'Bạn gửi ticket quá nhanh, chờ vài phút rồi thử lại.');
      const now = Date.now();
      const t = { id: crypto.randomBytes(6).toString('hex'), owner: me, subject, category, status: 'open', created: now, updated: now, ua: false, aa: true, msgs: [{ by: me, admin: false, text, t: now }] };
      tickets.unshift(t);
      if (tickets.length > 3000) db.tickets = tickets.filter((x, i) => i < 3000 || x.status !== 'closed').slice(0, 3000);
      save();
      return send(res, 201, { ticket: ticketOut(t, false, true) });
    }
    const mm = p.match(/^\/api\/(admin\/)?tickets\/([a-f0-9]{12})(?:\/(reply|close))?$/);
    const t = mm && tickets.find(x => x.id === mm[2]);
    if (!t) return fail(res, 404, 'Không tìm thấy ticket này.');
    if (!adminRoute && t.owner !== me) return fail(res, 404, 'Không tìm thấy ticket này.');
    if (m === 'GET' && !mm[3] && !adminRoute) {
      if (t.ua) { t.ua = false; save(); }
      return send(res, 200, { ticket: ticketOut(t, false, true) });
    }
    if (m === 'POST' && mm[3] === 'reply') {
      const b = await readBody(req);
      const text = clean(b.text, 2000);
      if (!text) return fail(res, 400, 'Nhập nội dung phản hồi.');
      if (!rateOk(ticketHits, me + ':r', 10, 60000)) return fail(res, 429, 'Bạn gửi quá nhanh, chờ vài giây rồi thử lại.');
      if (t.msgs.length >= 200) return fail(res, 400, 'Ticket này đã quá dài, hãy đóng và mở ticket mới.');
      const now = Date.now();
      if (adminRoute) {
        t.msgs.push({ by: me, admin: true, text, t: now });
        t.status = TK_STATUS.includes(b.status) ? b.status : 'pending';
        t.ua = true; t.aa = false;
        notifyUser(t.owner, 'DARKTOOL: ticket của bạn có phản hồi', '<p>Quản trị viên đã phản hồi ticket <b>' + eh(t.subject) + '</b>:</p><p>' + eh(text.slice(0, 500)) + '</p><p>Mở DARKTOOL, vào Hỗ trợ · Ticket để xem và trả lời.</p>');
      } else {
        if (t.status === 'closed') return fail(res, 400, 'Ticket này đã đóng. Hãy gửi ticket mới nếu cần hỗ trợ thêm.');
        t.msgs.push({ by: me, admin: false, text, t: now });
        t.status = 'open';
        t.aa = true;
      }
      t.updated = now;
      save();
      return send(res, 200, { ticket: ticketOut(t, adminRoute, true) });
    }
    if (m === 'POST' && mm[3] === 'close' && !adminRoute) {
      if (t.status !== 'closed') { t.status = 'closed'; t.updated = Date.now(); t.aa = false; save(); }
      return send(res, 200, { ticket: ticketOut(t, false, true) });
    }
    if (adminRoute && !mm[3] && m === 'PUT') {
      const b = await readBody(req);
      if (b.status !== undefined) {
        if (!TK_STATUS.includes(b.status)) return fail(res, 400, 'Trạng thái không hợp lệ.');
        if (b.status !== t.status) { t.status = b.status; t.updated = Date.now(); t.ua = true; }
      }
      if (b.seen) t.aa = false;
      save();
      return send(res, 200, { ticket: ticketOut(t, true, true) });
    }
    if (adminRoute && !mm[3] && m === 'DELETE') {
      db.tickets = tickets.filter(x => x !== t);
      save();
      return send(res, 200, { ok: true });
    }
    return fail(res, 405, 'Không hỗ trợ thao tác này.');
  }
  // Quản trị huy hiệu: tạo, sửa, xóa và gắn hoặc gỡ huy hiệu cho thành viên (chỉ quản trị viên)
  if (p === '/api/admin/badges' || p.startsWith('/api/admin/badges/')) {
    const me = authUser(req);
    if (!me || !isAdmin(me)) return fail(res, 403, 'Chỉ quản trị viên.');
    const badges = badgeList();
    const view = () => ({ badges: badges.map(x => ({ id: x.id, name: x.name, color: x.color, icon: x.icon, desc: x.desc || '', members: Object.keys(db.users).filter(u => ((db.users[u].badges) || []).includes(x.id)) })) });
    if (m === 'GET' && p === '/api/admin/badges') return send(res, 200, view());
    const b = await readBody(req);
    const name = clean(b.name, 30), icon = clean(b.icon, 4), desc = clean(b.desc, 120), color = String(b.color ?? '');
    const colorOk = /^#[0-9a-fA-F]{6}$/.test(color);
    if (m === 'POST' && p === '/api/admin/badges') {
      if (!name) return fail(res, 400, 'Nhập tên huy hiệu.');
      if (!colorOk) return fail(res, 400, 'Chọn màu cho huy hiệu.');
      if (badges.length >= 100) return fail(res, 400, 'Đã đạt tối đa 100 huy hiệu.');
      badges.push({ id: 'b' + crypto.randomBytes(4).toString('hex'), name, color, icon, desc, created: Date.now() });
      save();
      return send(res, 201, view());
    }
    const mm = p.match(/^\/api\/admin\/badges\/([a-z0-9]{2,20})(?:\/(members)(?:\/([A-Za-z0-9_.-]{3,24}))?)?$/);
    const badge = mm && badges.find(x => x.id === mm[1]);
    if (!badge) return fail(res, 404, 'Không tìm thấy huy hiệu này.');
    if (!mm[2]) {
      if (m === 'PUT') {
        if (!name) return fail(res, 400, 'Nhập tên huy hiệu.');
        if (!colorOk) return fail(res, 400, 'Chọn màu cho huy hiệu.');
        Object.assign(badge, { name, color, icon, desc });
        save();
        return send(res, 200, view());
      }
      if (m === 'DELETE') {
        Object.values(db.users).forEach(u => { if (u.badges) u.badges = u.badges.filter(x => x !== badge.id); });
        db.badges = badges.filter(x => x !== badge);
        save();
        return send(res, 200, view());
      }
      return fail(res, 405, 'Không hỗ trợ thao tác này.');
    }
    if (m === 'POST' && !mm[3]) {
      const u = key(b.username);
      if (!db.users[u]) return fail(res, 404, 'Không tìm thấy thành viên này.');
      db.users[u].badges = db.users[u].badges || [];
      if (!db.users[u].badges.includes(badge.id)) db.users[u].badges.push(badge.id);
      save();
      return send(res, 200, view());
    }
    if (m === 'DELETE' && mm[3]) {
      const u = key(mm[3]);
      if (db.users[u] && db.users[u].badges) db.users[u].badges = db.users[u].badges.filter(x => x !== badge.id);
      save();
      return send(res, 200, view());
    }
    return fail(res, 405, 'Không hỗ trợ thao tác này.');
  }
  if (await handleLaunchApi(req, res, url)) return;
  if (p.startsWith('/api/mail-portal') && !MONGO_URI) return fail(res, 503, 'Mail Portal cần kết nối MongoDB (đặt biến MONGO_URI).');
  if (await handleMailPortalApi(req, res, url)) return true;
  return fail(res, 404, 'Không có API này.');
}

// ---------- YouTube: tìm video nhạc. Khóa API chỉ nằm trên máy chủ, không gửi xuống trình duyệt ----------
const YT_KEY = process.env.YOUTUBE_API_KEY || '';
// Trợ lý code: ANTHROPIC_API_KEY (khóa API), CODE_AI_MODEL (mặc định claude-sonnet-5-5), CODE_AI_COST_XU (xu mỗi lượt, mặc định 1)
const CODE_AI_KEY = process.env.ANTHROPIC_API_KEY || '';
const CODE_AI_MODEL = process.env.CODE_AI_MODEL || 'claude-sonnet-5-5';
const CODE_AI_COST_XU = Math.max(0, Math.round(Number(process.env.CODE_AI_COST_XU ?? 1)) || 0);
const CODE_AI_MAX_CHARS = 6000;
const codeAiHits = new Map();
const YT_CACHE_MS = 10 * 60 * 1000; // nhớ kết quả 10 phút để tiết kiệm hạn mức YouTube
const ytCache = new Map();

// Dán link YouTube vào ô tìm nhạc: lấy mã video từ link (watch?v=, youtu.be, shorts, embed, live, music.youtube.com)
const YT_LINK_RE = /^(https?:\/\/|(?:www\.|m\.|music\.)?(?:youtube\.com|youtu\.be)\/)/i;
const ytLooksLikeLink = s => YT_LINK_RE.test(String(s || '').trim());
function ytParseUrl(s) {
  s = String(s || '').trim();
  try { return new URL(/^https?:\/\//i.test(s) ? s : 'https://' + s); } catch (e) { return null; }
}
function ytVideoId(s) {
  const u = ytParseUrl(s);
  if (!u) return '';
  const host = u.hostname.replace(/^(www|m|music)\./i, '').toLowerCase();
  let id = '';
  if (host === 'youtu.be') id = u.pathname.split('/')[1] || '';
  else if (host === 'youtube.com' || host === 'youtube-nocookie.com') {
    if (u.pathname === '/watch') id = u.searchParams.get('v') || '';
    else { const m = /^\/(?:shorts|embed|live|v)\/([\w-]{11})/.exec(u.pathname); if (m) id = m[1]; }
  }
  return /^[\w-]{11}$/.test(id) ? id : '';
}
function ytLinkError(s) {
  const u = ytParseUrl(s);
  const host = u ? u.hostname.replace(/^(www|m|music)\./i, '').toLowerCase() : '';
  if (!u || !['youtube.com', 'youtu.be', 'youtube-nocookie.com'].includes(host)) return 'Chỉ hỗ trợ link YouTube (youtube.com hoặc youtu.be).';
  if (u.searchParams.get('list') && !u.searchParams.get('v')) return 'Link danh sách phát chưa đúng, hãy kiểm tra lại.';
  return 'Link YouTube chưa đúng, hãy kiểm tra lại.';
}
// Link danh sách phát: /playlist?list=... (không có v=). Link watch?v=...&list=... vẫn coi là một video.
function ytPlaylistId(s) {
  const u = ytParseUrl(s);
  if (!u) return '';
  const host = u.hostname.replace(/^(www|m|music)\./i, '').toLowerCase();
  if (host !== 'youtube.com' || u.searchParams.get('v')) return '';
  const id = u.searchParams.get('list') || '';
  return /^[\w-]{10,64}$/.test(id) ? id : '';
}
// Lấy tối đa 50 bài đầu của danh sách phát, bỏ video riêng tư hoặc không cho nhúng. Cần YOUTUBE_API_KEY.
async function ytPlaylistInfo(pl) {
  if (!YT_KEY) return { code: 503, error: 'Dán link danh sách phát cần khóa YouTube (YOUTUBE_API_KEY) trên máy chủ.' };
  const g = async (ep, params) => {
    const r = await fetch('https://www.googleapis.com/youtube/v3/' + ep + '?' + new URLSearchParams({ ...params, key: YT_KEY }), { signal: AbortSignal.timeout(8000) });
    return { r, d: await r.json().catch(() => ({})) };
  };
  try {
    const li = await g('playlistItems', { part: 'snippet,status', playlistId: pl, maxResults: '50' });
    if (!li.r.ok) {
      if (li.r.status === 404) return { code: 404, error: 'Không tìm thấy danh sách phát này (có thể đã bị xóa hoặc là danh sách tự động của YouTube).' };
      if (li.r.status === 403) return { code: 403, error: 'Danh sách phát này để riêng tư, hãy chuyển sang công khai hoặc không công khai.' };
      console.error('YouTube trả lỗi khi tra danh sách phát:', li.r.status, (li.d && li.d.error && li.d.error.message) || '');
      return { code: 502, error: 'YouTube đang từ chối yêu cầu, thử lại sau.' };
    }
    const ids = [...new Set((li.d.items || [])
      .filter(it => it.snippet && it.snippet.resourceId && /^[\w-]{11}$/.test(it.snippet.resourceId.videoId || '') && !(it.status && it.status.privacyStatus === 'private'))
      .map(it => it.snippet.resourceId.videoId))];
    if (!ids.length) return { code: 404, error: 'Danh sách phát này không có video nào phát được.' };
    const vd = await g('videos', { part: 'snippet,status', id: ids.join(',') });
    if (!vd.r.ok) return { code: 502, error: 'YouTube đang từ chối yêu cầu, thử lại sau.' };
    const byId = new Map((vd.d.items || []).filter(v => !(v.status && v.status.embeddable === false)).map(v => {
      const th = v.snippet.thumbnails || {};
      return [v.id, { id: v.id, title: v.snippet.title, channel: v.snippet.channelTitle, thumb: (th.medium || th.default || {}).url || '' }];
    }));
    const items = ids.map(id => byId.get(id)).filter(Boolean);
    if (!items.length) return { code: 404, error: 'Các video trong danh sách này đều không cho phát ở nơi khác.' };
    let title = '';
    try { const pd = await g('playlists', { part: 'snippet', id: pl }); title = ((pd.d.items || [])[0] || { snippet: {} }).snippet.title || ''; } catch (e) { /* không có tên thì bỏ qua */ }
    return { items, title };
  } catch (e) {
    console.error('Không gọi được YouTube khi tra danh sách phát:', e.message);
    return { code: 502, error: 'Không kết nối được YouTube.' };
  }
}
// Lấy tên bài, kênh, ảnh bìa của một video từ mã video. Có khóa API thì hỏi YouTube Data API, nếu không (hoặc API lỗi) thì dùng oEmbed.
async function ytVideoInfo(id) {
  if (YT_KEY) {
    try {
      const r = await fetch('https://www.googleapis.com/youtube/v3/videos?' + new URLSearchParams({ part: 'snippet,status', id, key: YT_KEY }));
      const d = await r.json();
      if (r.ok) {
        const it = (d.items || [])[0];
        if (!it) return { code: 404, error: 'Không tìm thấy video này (có thể đã bị gỡ hoặc để riêng tư).' };
        if (it.status && it.status.embeddable === false) return { code: 403, error: 'Chủ video không cho phát ở nơi khác, hãy thử link khác.' };
        const th = it.snippet.thumbnails || {};
        return { item: { id, title: it.snippet.title, channel: it.snippet.channelTitle, thumb: (th.medium || th.default || {}).url || '' } };
      }
      console.error('YouTube trả lỗi khi tra link:', r.status, (d && d.error && d.error.message) || '');
    } catch (e) {
      console.error('Không gọi được YouTube khi tra link:', e.message);
    }
  }
  try {
    const r = await fetch('https://www.youtube.com/oembed?format=json&url=' + encodeURIComponent('https://www.youtube.com/watch?v=' + id), { signal: AbortSignal.timeout(8000) });
    if (r.status === 404) return { code: 404, error: 'Không tìm thấy video này (có thể đã bị gỡ hoặc để riêng tư).' };
    if (r.status === 401 || r.status === 403) return { code: 403, error: 'Chủ video không cho phát ở nơi khác, hãy thử link khác.' };
    if (!r.ok) return { code: 502, error: 'YouTube đang từ chối yêu cầu, thử lại sau.' };
    const d = await r.json();
    return { item: { id, title: String(d.title || ''), channel: String(d.author_name || ''), thumb: String(d.thumbnail_url || '') } };
  } catch (e) {
    console.error('Không gọi được oEmbed:', e.message);
    return { code: 502, error: 'Không kết nối được YouTube.' };
  }
}

// ---------- Quản trị, sao lưu, chống spam ----------
const ADMINS = (process.env.ADMIN_USERS || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
// Admin theo email (mặc định darktoolvn@gmail.com, đổi bằng ADMIN_EMAILS) hoặc theo tên đăng nhập trong ADMIN_USERS
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || 'darktoolvn@gmail.com').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
// Quản trị viên cấu hình trên máy chủ (ADMIN_USERS, ADMIN_EMAILS): không gỡ được trên giao diện
const isRootAdmin = k => ADMINS.includes(k) || ADMIN_EMAILS.includes(String((db.users[k] || {}).email || ''));
// Quản trị viên: người cấu hình trên máy chủ, hoặc người được cấp quyền trong Website Control (cờ adminGranted)
const isAdmin = k => isRootAdmin(k) || !!(db.users[k] && db.users[k].adminGranted);

// Thông tin một thành viên cho trang Quản lý thành viên (không bao giờ gửi mật khẩu)
function memberRow(k, postCount) {
  const u = db.users[k] || {};
  return {
    username: k,
    name: clean((u.profile || {}).name || '', 60),
    email: u.email || '',
    created: u.created || 0,
    banned: !!u.banned,
    admin: isAdmin(k),
    google: !!u.google,
    xu: xuBalance(k),
    posts: postCount[k] || 0,
    tags: userRoles(k),
    root: isRootAdmin(k),
    granted: !!u.adminGranted,
  };
}
// Số góp ý của từng thành viên, tính một lần cho cả danh sách
function postCountMap() {
  const c = {};
  db.posts.forEach(x => { c[x.author] = (c[x.author] || 0) + 1; });
  return c;
}
const AT_MAX = 50;
const AT_URL_RE = /^https?:\/\/[^\s]{3,300}$/i;
const AI_FAQ = [
  { t: 'Quên mật khẩu', k: ['quen mat khau', 'reset mat khau', 'dat lai mat khau', 'doi mat khau'], a: 'Ở màn hình đăng nhập, bấm "Quên mật khẩu?", nhập email đã đăng ký và làm theo link trong thư để đặt mật khẩu mới. Nếu không nhận được thư, hãy kiểm tra mục Spam hoặc liên hệ hỗ trợ qua Telegram, Discord hoặc Facebook (xem cuối trang).' },
  { t: 'Đăng ký tài khoản', k: ['dang ky', 'tao tai khoan', 'mat khau', 'google', 'email', 'dang nhap'], a: 'Bạn đăng ký bằng email và mật khẩu (ít nhất 8 ký tự, gồm chữ cái và chữ số), hoặc đăng nhập bằng Google. Khi đăng ký có bước xác minh Cloudflare, bạn làm theo hướng dẫn trên màn hình.' },
  { t: 'Tỷ giá xu', k: ['ty gia', 'menh gia', 'bao nhieu xu', '1 xu', 'gia xu', '400'], a: 'Tỷ giá: 1 xu = 400 VNĐ. Vì vậy 10.000đ = 25 xu, 20.000đ = 50 xu, 50.000đ = 125 xu, 100.000đ = 250 xu, 250.000đ = 625 xu, 500.000đ = 1.250 xu.' },
  { t: 'Cách nạp xu', k: ['nap xu', 'nap tien', 'chuyen khoan', 'vietqr', 'ngan hang', 'cach nap'], a: 'Cách nạp xu: vào mục Nạp xu, chọn ngân hàng nhận, chọn mệnh giá hoặc nhập số xu, rồi bấm tạo mã VietQR và chuyển khoản. Nạp tối thiểu 25 xu, tối đa 31.250 xu. Đơn chưa thanh toán sau 30 phút sẽ tự hủy.' },
  { t: 'Đã chuyển khoản mà chưa thấy xu', k: ['het han', '30 phut', 'huy don', 'chua thay xu', 'chua nhan xu', 'da chuyen khoan', 'chuyen roi'], a: 'Đơn chưa thanh toán sau 30 phút sẽ tự hủy, bạn tạo mã mới để nạp lại. Nếu đã chuyển khoản mà chưa thấy xu, bạn liên hệ hỗ trợ kèm ảnh giao dịch để được kiểm tra.' },
  { t: 'Đăng tool online', k: ['dang tool', 'ra mat tool', 'dang & ra mat', 'tool online', '5 xu', 'dang cong cu'], a: 'Thành viên đăng tool ở mục Đăng & Ra mắt tool, mỗi lần đăng tốn 5 xu. Đơn được quản trị viên duyệt. Nếu bị từ chối, xu sẽ được hoàn lại.' },
  { t: 'Tool của quản trị viên', k: ['quan tri', 'admin dang', 'tool noi bat', 'dau trang tool online'], a: 'Tool do quản trị viên đăng hiện ở đầu trang Tool Online, phía trên danh sách tool của thành viên.' },
  { t: 'Chat chung', k: ['chat chung', 'emoji', 'nhan dan', 'sticker', 'tin nhan'], a: 'Chat chung nằm ở đầu trang Cộng Đồng. Bạn bấm 😊 để chọn emoji hoặc 🏷️ để gửi nhãn dán.' },
  { t: 'Chỉnh sửa hồ sơ', k: ['ho so', 'anh dai dien', 'avatar', 'banner', 'anh nen', 'anh bia', 'chinh sua ho so'], a: 'Vào Hồ sơ rồi bấm Chỉnh sửa hồ sơ để đổi ảnh đại diện. Nút Đổi banner ở góc trên bên phải ảnh bìa dùng để thêm ảnh nền.' },
  { t: 'Tìm công cụ', k: ['cong cu', 'tool nao', 'bao nhieu tool', 'bao nhieu cong cu', 'tim cong cu', 'tim kiem', 'co gi'], a: 'DARKTOOL có hơn 340 công cụ. Bạn dùng ô tìm kiếm trên đầu trang để tìm nhanh công cụ mình cần.' },
  { t: 'Phòng nghe và xem phim', k: ['phong nghe', 'nghe nhac chung', 'xem phim', 'xem chung', 'dan link', 'link youtube', 'playlist'], a: 'Vào Phòng nghe, chọn phòng rồi tìm bài hoặc dán link YouTube (video hoặc danh sách phát). Tab Phim lọc video dài để xem phim chung. Ai đăng nhập cũng bấm phát, tua và chat được.' },
  { t: 'Trợ lý code', k: ['tro ly code', 'viet code', 'sua loi code', 'giai thich code', 'lap trinh'], a: 'Trợ lý code nằm ở mục Trợ lý code: chọn viết, giải thích, sửa lỗi hoặc đánh giá code. Mỗi lượt dùng tốn một ít xu và cần đăng nhập.' },
  { t: 'AI Hub', k: ['ai hub', 'cong cu ai', 'mo hinh ai', 'chatgpt', 'gemini', 'claude'], a: 'AI Hub tổng hợp các công cụ và mô hình AI phổ biến, có ô tìm và lọc theo nhóm. Bạn mở mục AI Hub để tra cứu.' },
  { t: 'Thống kê', k: ['thong ke', 'luot truy cap', 'bieu do', 'bao nhieu nguoi dung'], a: 'Mục Thống kê có biểu đồ lượt truy cập, thành viên mới, bài góp ý và tool được duyệt trong 30 ngày gần nhất.' },
  { t: 'Liên hệ hỗ trợ', k: ['ho tro', 'lien he', 'telegram', 'discord', 'facebook', 'bao loi', 'gop y'], a: 'Bạn liên hệ hỗ trợ qua Telegram: https://t.me/+4rKKGmf00iliYzA1 , Discord: https://discord.gg/zYYtB7ky2b , hoặc Facebook: https://www.facebook.com/tien.thu.1008' },
];
const AI_FALLBACK = 'Mình chưa có câu trả lời cho câu này. Bạn thử hỏi về: đăng ký, nạp xu, tỷ giá, đăng tool online, hồ sơ, chat chung, hoặc liên hệ hỗ trợ qua Telegram, Discord, Facebook.';
function aiNorm(s) { return String(s || '').toLowerCase().replace(/đ/g, 'd').normalize('NFD').replace(/[\u0300-\u036f]/g, ''); }
const AI_STOP = new Set(['la', 'va', 'cua', 'cho', 'toi', 'minh', 'ban', 'the', 'nao', 'sao', 'co', 'khong', 'duoc', 'nhu', 'gi', 'o', 'dau', 'lam', 'muon', 'can', 'hoi', 'thi', 'a', 'ah', 'nhe', 'voi', 'em', 'anh', 'chi', 'cac', 'mot', 'nay', 'kia', 'de', 'tren', 'trong', 'vao', 'ra']);
const aiTokens = s => aiNorm(s).split(/[^a-z0-9]+/).filter(w => w && !AI_STOP.has(w));
// Chấm điểm: cụm từ khóa trùng khớp nguyên cụm được nhiều điểm nhất, từ đơn trùng một phần được ít điểm hơn
function aiScore(q, f) {
  const t = aiNorm(q), toks = new Set(aiTokens(q));
  let s = 0;
  for (const w of f.k) {
    if (t.includes(w)) { s += 2 + w.split(' ').length; continue; }
    const parts = w.split(' ').filter(x => x.length > 1);
    const hit = parts.filter(x => toks.has(x)).length;
    if (hit) s += hit / parts.length * 1.5;
  }
  return s;
}
function aiAnswer(q) {
  const ranked = [...(db.faqCustom || []), ...AI_FAQ].map(f => ({ f, s: aiScore(q, f) })).filter(x => x.s > 0.9).sort((a, b) => b.s - a.s);
  if (!ranked.length) return { reply: AI_FALLBACK, related: AI_SUGGEST.slice(0, 4) };
  const rel = ranked.slice(1, 4).map(x => x.f.t).filter(Boolean);
  return { reply: ranked[0].f.a, related: rel };
}
const AI_SUGGEST = ['Cách nạp xu', 'Tỷ giá xu', 'Đăng tool online', 'Quên mật khẩu', 'Liên hệ hỗ trợ'];
function eh(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function notifyUser(username, subject, html) {
  const em = (db.users[username] || {}).email;
  if (!em || (!RESEND_API_KEY && !BREVO_API_KEY)) return;
  sendMail(em, subject, html).catch(() => {});
}
function faqOut() { return (db.faqCustom || []).map(x => ({ id: x.id, keys: x.k, a: x.a })); }
// Kích thước khung hiển thị của tool: nhỏ, vừa, lớn hoặc tùy chỉnh (rộng 280-1400 px, cao ảnh 120-800 px)
function frameOf(b) {
  const frame = ['sm', 'md', 'lg', 'custom'].includes(b.frame) ? b.frame : 'md';
  const num = (v, lo, hi, d) => { const n = Math.round(Number(v)); return Number.isFinite(n) && n > 0 ? Math.min(hi, Math.max(lo, n)) : d; };
  return frame === 'custom' ? { frame, fw: num(b.fw, 280, 1400, 900), fh: num(b.fh, 120, 800, 320) } : { frame, fw: 0, fh: 0 };
}
function adminToolsOut() { return (db.adminTools || []).slice().sort((a, b) => b.created - a.created).map(x => ({ id: x.id, title: x.title, tagline: x.tagline, desc: x.desc, url: x.url, btn: x.btn, icon: x.icon, frame: x.frame || 'md', fw: x.fw || 0, fh: x.fh || 0, image: x.image || '', created: x.created })); }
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
function postLimited(user) {
  const now = Date.now();
  const list = (postHits.get(user) || []).filter(t => now - t < 10 * 60000);
  if (list.length >= 5) return true;
  list.push(now);
  postHits.set(user, list);
  return false;
}

// ---------- Phục vụ file tĩnh ----------
const zlib = require('zlib');
const gzCache = new Map(); // tên file -> { tag, body }
// Nén gzip HTML/JSON và trả 304 khi trình duyệt đã có bản mới nhất
function serveCompressed(req, res, name, file, st) {
  const tag = 'W/"' + st.size + '-' + Math.floor(st.mtimeMs) + '"';
  const head = { 'Cache-Control': 'no-cache', ETag: tag, Vary: 'Accept-Encoding' };
  if (req.headers['if-none-match'] === tag) { res.writeHead(304, head); return res.end(); }
  let hit = gzCache.get(name);
  if (!hit || hit.tag !== tag) { hit = { tag, body: zlib.gzipSync(fs.readFileSync(file), { level: 9 }) }; gzCache.set(name, hit); }
  res.writeHead(200, Object.assign(head, { 'Content-Type': MIME[path.extname(name)], 'Content-Encoding': 'gzip', 'Content-Length': hit.body.length }));
  res.end(req.method === 'HEAD' ? undefined : hit.body);
}

// ---------- Lỗi phía trình duyệt, gửi về cho quản trị ----------
const errHits = new Map(); // IP -> [thời điểm]
function addClientError(ip, b) {
  const now = Date.now(), list = (errHits.get(ip) || []).filter(t => now - t < 60000);
  if (errHits.size > 5000) errHits.clear();
  if (list.length >= 10) return false;
  list.push(now); errHits.set(ip, list);
  const cut = (v, n) => String(v || '').replace(/(token=|Bearer )[^&\s]+/gi, '$1***').slice(0, n);
  const e = { msg: cut(b.msg, 300), where: cut(b.where, 200), page: cut(b.page, 80), ua: cut(b.ua, 160) };
  if (!e.msg) return false;
  db.clientErrors = db.clientErrors || [];
  const old = db.clientErrors.find(x => x.msg === e.msg && x.where === e.where);
  if (old) { old.count++; old.last = now; old.page = e.page; old.ua = e.ua; }
  else db.clientErrors.unshift(Object.assign(e, { count: 1, last: now }));
  db.clientErrors = db.clientErrors.sort((a, c) => c.last - a.last).slice(0, 100);
  save();
  return true;
}

function serveFile(req, res, name) {
  const file = path.join(DIR, name);
  fs.stat(file, (err, st) => {
    if (err || !st.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Không tìm thấy trang');
    }
    const type = MIME[path.extname(name)] || 'application/octet-stream';
    const cache = (name.endsWith('.html') || name.endsWith('.json')) ? 'no-cache' : 'public, max-age=3600';
    const range = req.headers.range;
    if (!range && (name.endsWith('.html') || name.endsWith('.json')) && /\bgzip\b/.test(req.headers['accept-encoding'] || '')) {
      try { return serveCompressed(req, res, name, file, st); } catch (e) { console.error('Lỗi nén file:', e.message); }
    }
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

// ---------- Đăng & Ra mắt tool (launchpad) ----------
// Cấu hình bằng biến môi trường: LAUNCH_FEE, LAUNCH_BANK_CODE, LAUNCH_BANK_ACCOUNT, LAUNCH_BANK_HOLDER, LAUNCH_WEBHOOK_KEY
const LAUNCH_FEE = Number(process.env.LAUNCH_FEE) || 5000;
const LAUNCH_BANK = {
  code: process.env.LAUNCH_BANK_CODE || 'MB',
  account: process.env.LAUNCH_BANK_ACCOUNT || '',
  holder: process.env.LAUNCH_BANK_HOLDER || '',
};
const LAUNCH_WEBHOOK_KEY = process.env.LAUNCH_WEBHOOK_KEY || '';
// Xu: 1 USD = XU_USD_VND đồng, 1 xu = XU_VND đồng. Đăng một tool tốn LAUNCH_COST_XU xu (mặc định 5 xu = 5.000đ)
const XU_USD_VND = Number(process.env.XU_USD_VND) || 25000;
const XU_VND = Number(process.env.XU_VND) || 400;
const XU_MIN = 25, XU_MAX = 31250; // nạp tối thiểu 25 xu (10.000đ), tối đa 31.250 xu (12.500.000đ)
const LAUNCH_COST_XU = Number(process.env.LAUNCH_COST_XU) || 5;
// Đẩy tool lên đầu Tool Online: trừ LAUNCH_BOOST_XU xu cho mỗi LAUNCH_BOOST_DAYS ngày (mặc định 10 xu / 7 ngày)
const LAUNCH_BOOST_XU = Number(process.env.LAUNCH_BOOST_XU) || 10;
const LAUNCH_BOOST_DAYS = Number(process.env.LAUNCH_BOOST_DAYS) || 7;
// Sửa tool đã duyệt và có hiệu lực ngay: trừ LAUNCH_EDIT_XU xu (gửi chờ duyệt thì miễn phí)
const LAUNCH_EDIT_XU = Number(process.env.LAUNCH_EDIT_XU) || 5;
const XU_EXPIRE_MS = 30 * 60 * 1000;   // đơn nạp hết hạn sau 30 phút
const XU_BANKS = [
  { id: 'cake', label: 'Cake by VPBank', bin: process.env.XU_CAKE_BIN || 'VPB', account: process.env.XU_CAKE_ACCOUNT || '', holder: process.env.XU_CAKE_HOLDER || '' },
  { id: 'timo', label: 'Timo Digital Bank', bin: process.env.XU_TIMO_BIN || 'TIMO', account: process.env.XU_TIMO_ACCOUNT || '', holder: process.env.XU_TIMO_HOLDER || '' },
];
const LAUNCH_CATS = ['AI & Machine Learning', 'Developer Tools', 'SaaS & Web Apps', 'Templates & Boilerplates', 'Productivity & Utilities', 'Open Source', 'Cloud & DevOps', 'E-Commerce & Bán Hàng', 'Game'];
const LAUNCH_MODELS = ['free', 'freemium', 'paid'];
const LAUNCH_MAX_PER_USER = 20;
const LAUNCH_BODY_MAX = 6 * 1024 * 1024; // đủ cho logo + 5 ảnh chụp đã nén
const LAUNCH_IMG_LIMIT = { logo: 400 * 1024, shot: 700 * 1024 };
const LAUNCH_IMG_DIR = path.join(path.dirname(DATA_FILE), 'launch-img');
const LAUNCH_ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const LAUNCH_IMG_RE = /^data:image\/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$/;
const LAUNCH_FILE_RE = /^\/api\/launch\/img\/([a-f0-9]{12}-(?:logo|s[0-4])(?:-[a-z0-9]{1,12})?\.(?:png|jpg|webp))$/;
const LAUNCH_MIME = { png: 'image/png', jpg: 'image/jpeg', webp: 'image/webp' };
// Ảnh đính kèm báo lỗi: tối đa 3 ảnh, mỗi ảnh tối đa 500 KB, lưu thành file riêng
const BUG_IMG_MAX = 3;
const BUG_IMG_BYTES = 500 * 1024;
const BUG_IMG_DIR = path.join(path.dirname(DATA_FILE), 'bug-img');
const BUG_IMG_RE = /^\/api\/admin\/bug-img\/([a-f0-9]{12}-[0-2]\.(?:png|jpg|webp))$/;
// ---------- Gửi file trong chat ----------
// CHAT_FILE_MAX_MB: dung lượng tối đa mỗi file, tính bằng MB (mặc định 100). Đặt 0 để không giới hạn từng file.
const CHAT_FILE_MAX = (() => {
  const raw = process.env.CHAT_FILE_MAX_MB, n = Number(raw);
  return raw !== undefined && raw !== '' && Number.isFinite(n) && n >= 0 ? Math.floor(n * 1048576) : 100 * 1048576;
})();
const CHAT_FILE_DIR = path.join(path.dirname(DATA_FILE), 'chat-files');
const CHAT_FILE_RE = /^\/api\/chat\/file\/([a-f0-9]{32})$/;
const chatFileHits = new Map();
// Nhận ra ảnh thật bằng vài byte đầu, không tin đuôi file hay Content-Type do người gửi khai
function chatImgType(file) {
  let fd;
  try {
    fd = fs.openSync(file, 'r');
    const b = Buffer.alloc(12);
    fs.readSync(fd, b, 0, 12, 0);
    if (b[0] === 0x89 && b.toString('latin1', 1, 4) === 'PNG') return 'image/png';
    if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
    if (b.toString('latin1', 0, 4) === 'GIF8') return 'image/gif';
    if (b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP') return 'image/webp';
  } catch (e) { /* không đọc được thì coi như file thường */ }
  finally { if (fd !== undefined) { try { fs.closeSync(fd); } catch (e) { /* bỏ qua */ } } }
  return '';
}
function removeChatFile(msg) {
  if (!msg || !msg.file || !/^[a-f0-9]{32}$/.test(msg.file.id)) return;
  try { fs.unlinkSync(path.join(CHAT_FILE_DIR, msg.file.id)); } catch (e) { /* file đã mất thì bỏ qua */ }
}
function trimChat() {
  if (db.chat.length > 500) {
    db.chat.slice(0, -500).forEach(removeChatFile);
    db.chat = db.chat.slice(-500);
  }
}
function chatFileName(raw) {
  let n = '';
  try { n = decodeURIComponent(String(raw || '')); } catch (e) { n = String(raw || ''); }
  n = n.replace(/[\u0000-\u001f\u007f\\/:*?"<>|]+/g, '_').trim().slice(0, 120);
  return n || 'file';
}
function removeBugImgs(r) {
  (r.images || []).forEach(u => {
    try { fs.unlinkSync(path.join(BUG_IMG_DIR, path.basename(u))); } catch (e) { /* file đã mất thì bỏ qua */ }
  });
}

const xesc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function launchBadgeSvg(item) {
  const name = xesc(String(item.name).slice(0, 26));
  return `<svg xmlns="http://www.w3.org/2000/svg" width="260" height="54" viewBox="0 0 260 54" role="img" aria-label="Featured on DARKTOOL: ${name}"><rect x="0.5" y="0.5" width="259" height="53" rx="14" fill="#0b0f1a" stroke="#7c3aed"/><text x="16" y="21" font-family="Arial,Helvetica,sans-serif" font-size="10" font-weight="700" fill="#a5b4fc" letter-spacing="1.2">FEATURED ON DARKTOOL</text><text x="16" y="41" font-family="Arial,Helvetica,sans-serif" font-size="15" font-weight="700" fill="#ffffff">${name}</text></svg>`;
}
const launchPublic = i => ({
  id: i.id, name: i.name, tagline: i.tagline, desc: i.desc, url: i.url, video: i.video,
  logo: i.logo, cats: i.cats, model: i.model, shots: i.shots, status: i.status, code: i.code,
  fee: i.fee, claimed: i.claimed, created: i.created, paidAt: i.paidAt, reason: i.reason, boostUntil: i.boostUntil || 0,
  pending: i.pending ? { name: i.pending.name, tagline: i.pending.tagline, desc: i.pending.desc, url: i.pending.url, video: i.pending.video, cats: i.pending.cats, model: i.pending.model, logo: i.pending.logo, shots: i.pending.shots } : null,
});
const xuBalance = u => (db.xu.wallets[u] && db.xu.wallets[u].xu) || 0;
function xuAdd(u, amount, reason) {
  const w = db.xu.wallets[u] || (db.xu.wallets[u] = { xu: 0, ledger: [] });
  w.xu += amount;
  w.ledger.unshift({ t: Date.now(), delta: amount, reason });
  w.ledger = w.ledger.slice(0, 100);
}
// Nhiệm vụ hằng ngày: điểm danh 6 xu, đăng bài 12 xu, ghép đôi App 18 xu; tối đa 36 xu mỗi ngày (giờ Việt Nam).
const TASK_XU = { checkin: 6, post: 12, pair: 18 };
const TASK_DAILY_CAP = 36;
const taskDay = () => new Date(Date.now() + 7 * 3600e3).toISOString().slice(0, 10);
function taskState(u) {
  db.tasks = db.tasks || {};
  const r = db.tasks[u];
  if (!r || r.day !== taskDay()) return { day: taskDay(), done: {}, earned: 0 };
  return r;
}
function taskAward(u, id) {
  if (!Object.prototype.hasOwnProperty.call(TASK_XU, id)) return { ok: false, error: 'Nhiệm vụ không tồn tại.' };
  const st = taskState(u);
  if (st.done[id]) return { ok: false, error: 'Hôm nay bạn đã nhận nhiệm vụ này rồi.' };
  if (st.earned + TASK_XU[id] > TASK_DAILY_CAP) return { ok: false, error: 'Đã đạt giới hạn ' + TASK_DAILY_CAP + ' xu mỗi ngày.' };
  st.done[id] = true; st.earned += TASK_XU[id];
  db.tasks[u] = st;
  xuAdd(u, TASK_XU[id], 'Nhiệm vụ hằng ngày: ' + id);
  save();
  return { ok: true, xu: TASK_XU[id] };
}
function xuSpend(u, amount, reason) {
  if (xuBalance(u) < amount) return false;
  xuAdd(u, -amount, reason);
  return true;
}
const { createMailPortalHandler, secretOk: portalSecretOk } = require('./mail-portal');
// Mở ticket hỗ trợ từ phía server (dùng cho nút "Báo mã lỗi" của Mail Portal)
function openTicket(user, subject, text, category) {
  const tickets = ticketList();
  if (tickets.filter(t => t.owner === user && t.status !== 'closed').length >= 5) return { ok: false, error: 'Bạn đang có 5 ticket chưa đóng. Hãy đóng bớt ticket cũ trước.' };
  if (!rateOk(ticketHits, user, 3, 600000)) return { ok: false, error: 'Bạn gửi ticket quá nhanh, chờ vài phút rồi thử lại.' };
  const now = Date.now();
  const t = { id: crypto.randomBytes(6).toString('hex'), owner: user, subject: clean(subject, 80), category: TK_CATS.includes(category) ? category : 'other', status: 'open', created: now, updated: now, ua: false, aa: true, msgs: [{ by: user, admin: false, text: clean(text, 2000), t: now }] };
  tickets.unshift(t);
  save();
  return { ok: true, id: t.id };
}
const handleMailPortalApi = createMailPortalHandler({
  authUser, isAdmin, readBody, send, fail, clean, xuBalance, xuSpend, xuAdd, save, openTicket,
});
function refundLaunch(item) {
  if (item.costXu && !item.refunded) { xuAdd(item.owner, item.costXu, 'Hoàn xu: tool chưa được duyệt'); item.refunded = true; }
}
function xuCode() {
  let c;
  do {
    c = 'NAP';
    for (let i = 0; i < 6; i++) c += LAUNCH_ALPHA[crypto.randomInt(LAUNCH_ALPHA.length)];
  } while (db.xu.orders.some(o => o.code === c) || db.launch.items.some(x => x.code === c));
  return c;
}
const xuOrderView = o => ({
  id: o.id, bank: o.bank, bankLabel: o.bankLabel, bin: o.bin, account: o.account, holder: o.holder,
  amountVnd: o.amountVnd, xu: o.xu, code: o.code, created: o.created, expires: o.expires, paidAt: o.paidAt,
  status: o.status === 'paid' ? 'paid' : (Date.now() > o.expires ? 'expired' : 'pending'),
});
const chatHits = new Map(), commentHits = new Map();
function rateOk(map, key, max, windowMs) {
  const now = Date.now();
  const arr = (map.get(key) || []).filter(t => now - t < windowMs);
  if (arr.length >= max) { map.set(key, arr); return false; }
  arr.push(now); map.set(key, arr);
  return true;
}
// Chỉnh sửa tool đã duyệt: bản đang chờ duyệt nằm ở item.pending, bản hiện tại vẫn hiển thị
function applyLaunchEdit(item, next) {
  const keep = new Set([next.logo, ...next.shots]);
  [item.logo, ...(item.shots || []), ...(item.pending ? [item.pending.logo, ...(item.pending.shots || [])] : [])]
    .filter(u => u && !keep.has(u)).forEach(dropLaunchImg);
  Object.assign(item, { name: next.name, tagline: next.tagline, desc: next.desc, url: next.url, video: next.video, cats: next.cats, model: next.model, logo: next.logo, shots: next.shots, updated: Date.now(), pending: null });
}
// Bỏ bản chờ duyệt, xóa file ảnh chỉ bản đó dùng (giữ lại ảnh nằm trong keepUrls và ảnh đang hiển thị)
function discardLaunchPending(item, keepUrls = []) {
  if (!item.pending) return;
  const live = new Set([item.logo, ...(item.shots || [])]);
  const keep = new Set(keepUrls);
  [item.pending.logo, ...(item.pending.shots || [])].filter(u => u && !live.has(u) && !keep.has(u)).forEach(dropLaunchImg);
  item.pending = null;
}
// Hàng chờ của quản trị: tool chờ thanh toán, chờ duyệt, và chỉnh sửa tool đã duyệt đang chờ duyệt
function adminQueue() {
  return db.launch.items.filter(x => x.status === 'pending_review' || x.status === 'await_payment' || (x.status === 'approved' && x.pending))
    .sort((a, b) => a.created - b.created)
    .map(i => i.status === 'approved' && i.pending
      ? { ...launchPublic({ ...i, name: i.pending.name, tagline: i.pending.tagline, desc: i.pending.desc, url: i.pending.url, video: i.pending.video, cats: i.pending.cats, model: i.pending.model, logo: i.pending.logo, shots: i.pending.shots, status: 'pending_edit', pending: null, code: '', reason: '' }), owner: i.owner }
      : { ...launchPublic(i), owner: i.owner });
}
const launchBoosted = i => (i.boostUntil || 0) > Date.now() || nitroActive(i.owner);
const launchApproved = i => ({ id: i.id, name: i.name, tagline: i.tagline, url: i.url, logo: i.logo, cats: i.cats, model: i.model, owner: i.owner, created: i.created, comments: db.launch.comments.filter(c => c.item === i.id).length });

function launchCode() {
  let c;
  do {
    c = 'DTL';
    for (let i = 0; i < 6; i++) c += LAUNCH_ALPHA[crypto.randomInt(LAUNCH_ALPHA.length)];
  } while (db.launch.items.some(x => x.code === c));
  return c;
}

function launchVideoOk(v) {
  let u;
  try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : 'https://' + v); } catch (e) { return false; }
  if (u.protocol !== 'https:') return false;
  const host = u.hostname.replace(/^www\./, '');
  return /(^|\.)(youtube\.com|youtu\.be|loom\.com|vimeo\.com)$/.test(host) || /\.mp4$/i.test(u.pathname);
}

function decodeLaunchImg(s, max) {
  const m = typeof s === 'string' ? LAUNCH_IMG_RE.exec(s) : null;
  if (!m) return null;
  const buf = Buffer.from(m[2], 'base64');
  if (!buf.length || buf.length > max) return null;
  return { buf, ext: m[1] === 'jpeg' ? 'jpg' : m[1] };
}

function saveLaunchImg(id, name, img) {
  fs.mkdirSync(LAUNCH_IMG_DIR, { recursive: true });
  const file = `${id}-${name}.${img.ext}`;
  fs.writeFileSync(path.join(LAUNCH_IMG_DIR, file), img.buf);
  return '/api/launch/img/' + file;
}

function dropLaunchImg(u) {
  if (!u) return;
  try { fs.unlinkSync(path.join(LAUNCH_IMG_DIR, path.basename(u))); } catch (e) { /* file đã mất thì bỏ qua */ }
}
function removeLaunchImgs(item) {
  [item.logo, ...(item.shots || [])].forEach(u => {
    if (!u) return;
    try { fs.unlinkSync(path.join(LAUNCH_IMG_DIR, path.basename(u))); } catch (e) { /* file đã mất thì bỏ qua */ }
  });
}

// Xóa toàn bộ tool của một tài khoản (gọi khi người dùng xóa tài khoản)
function purgeLaunch(user) {
  db.launch.items.filter(x => x.owner === user).forEach(removeLaunchImgs);
  const gone = new Set(db.launch.items.filter(x => x.owner === user).map(x => x.id));
  db.launch.items = db.launch.items.filter(x => x.owner !== user);
  db.launch.comments = db.launch.comments.filter(c => c.author !== user && !gone.has(c.item));
  db.chat.filter(x => x.author === user).forEach(removeChatFile);
  db.chat = db.chat.filter(x => x.author !== user);
  delete db.xu.wallets[user];
  if (db.shop && db.shop.owned) delete db.shop.owned[user];
  db.xu.orders = db.xu.orders.filter(o => o.owner !== user);
}

function launchValidate(b, cur) {
  const name = clean(b.name, 60), tagline = clean(b.tagline, 120), desc = clean(b.desc, 2000);
  if (!name) return 'Nhập tên sản phẩm.';
  if (!tagline) return 'Nhập tagline ngắn gọn.';
  if (desc.length < 40) return 'Mô tả chi tiết cần ít nhất 40 ký tự.';
  const raw = clean(b.url, 300);
  let url;
  try { url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : 'https://' + raw); } catch (e) { return 'Link website không hợp lệ.'; }
  if (url.protocol !== 'https:' || !url.hostname.includes('.')) return 'Website phải dùng HTTPS và là tên miền hợp lệ.';
  const video = clean(b.video, 300);
  if (video && !launchVideoOk(video)) return 'Link video chưa hợp lệ. Dùng YouTube, Loom, Vimeo hoặc link .mp4 (https).';
  const cats = [...new Set(Array.isArray(b.cats) ? b.cats.filter(c => LAUNCH_CATS.includes(c)) : [])];
  if (cats.length < 1 || cats.length > 2) return 'Chọn 1–2 danh mục hợp lệ.';
  if (!LAUNCH_MODELS.includes(b.model)) return 'Chọn mô hình định giá.';
  const curShots = cur ? (cur.shots || []) : [];
  // Khi sửa: giữ logo cũ nếu không gửi logo mới
  const logoKeep = !!cur && (!b.logo || b.logo === cur.logo);
  const logoImg = logoKeep ? null : decodeLaunchImg(b.logo, LAUNCH_IMG_LIMIT.logo);
  if (!logoKeep && !logoImg) return 'Logo không hợp lệ hoặc quá lớn (PNG, JPG hoặc WebP, tối đa 400KB).';
  const shotsRaw = Array.isArray(b.shots) ? b.shots : [];
  if (shotsRaw.length > 5) return 'Tối đa 5 ảnh chụp.';
  // Ảnh cũ giữ nguyên bằng đường dẫn; ảnh mới là chuỗi data URL
  const shotPlan = shotsRaw.map(x => (typeof x === 'string' && curShots.includes(x)) ? x : decodeLaunchImg(x, LAUNCH_IMG_LIMIT.shot));
  if (shotPlan.some(x => !x)) return 'Ảnh chụp không hợp lệ hoặc quá lớn (tối đa 700KB mỗi ảnh).';
  return { name, tagline, desc, url: url.href, video, cats, model: b.model, logoImg, logoKeep: logoKeep ? cur.logo : '', shotPlan };
}

// Khóa webhook: null = chưa cấu hình, true = đúng, false = sai
function launchWebhookOk(req) {
  if (!LAUNCH_WEBHOOK_KEY) return null;
  const h = String(req.headers.authorization || '');
  const given = h.startsWith('Apikey ') ? h.slice(7) : String(req.headers['x-webhook-key'] || '');
  const a = Buffer.from(given), b = Buffer.from(LAUNCH_WEBHOOK_KEY);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function handleLaunchApi(req, res, url) {
  const p = url.pathname, m = req.method;
  if (!p.startsWith('/api/launch') && !p.startsWith('/api/admin/launch') && !p.startsWith('/api/xu') && p !== '/api/leaderboard') return false;

  // Ảnh logo và ảnh chụp: tên file ngẫu nhiên 48 bit, tải được bằng thẻ <img>
  const file = p.match(LAUNCH_FILE_RE);
  if (m === 'GET' && file) {
    const full = path.join(LAUNCH_IMG_DIR, file[1]);
    fs.stat(full, (err, st) => {
      if (err || !st.isFile()) return fail(res, 404, 'Không tìm thấy ảnh.');
      res.writeHead(200, {
        'Content-Type': LAUNCH_MIME[path.extname(full).slice(1)],
        'Content-Length': st.size,
        'Cache-Control': 'public, max-age=86400',
        'X-Content-Type-Options': 'nosniff',
      });
      fs.createReadStream(full).pipe(res);
    });
    return true;
  }

  // Công khai
  // Bảng xếp hạng: 10 điểm mỗi tool đã duyệt, 1 điểm mỗi lượt ủng hộ bài viết (không tính tự ủng hộ)
  if (m === 'GET' && p === '/api/leaderboard') {
    const rows = {};
    const rowOf = k => rows[k] || (rows[k] = {
      username: k, name: (db.users[k] && db.users[k].profile && db.users[k].profile.name) || k, tools: 0, votes: 0, deco: decoOf(k), av: avVOf(k),
    });
    db.launch.items.filter(i => i.status === 'approved').forEach(i => { rowOf(i.owner).tools++; });
    db.posts.forEach(x => {
      const n = x.votes.filter(u => u !== x.author).length;
      if (n > 0) rowOf(x.author).votes += n;
    });
    const makers = Object.values(rows)
      .map(r => ({ ...r, score: r.tools * 10 + r.votes }))
      .filter(r => r.score > 0)
      .sort((a, b) => b.score - a.score || a.username.localeCompare(b.username))
      .slice(0, 20);
    const posts = db.posts
      .map(x => ({ id: x.id, author: x.author, category: x.category, text: x.text.slice(0, 140), votes: x.votes.filter(u => u !== x.author).length, created: x.created }))
      .filter(x => x.votes > 0)
      .sort((a, b) => b.votes - a.votes || b.created - a.created)
      .slice(0, 10);
    send(res, 200, { makers, posts });
    return true;
  }

  // Huy hiệu SVG cho tool đã duyệt (công khai, chỉ tool đã duyệt mới có)
  const badge = p.match(/^\/api\/launch\/badge\/([a-f0-9]{12})\.svg$/);
  if (m === 'GET' && badge) {
    const item = db.launch.items.find(i => i.id === badge[1] && i.status === 'approved');
    if (!item) {
      res.writeHead(404, { 'Content-Type': 'image/svg+xml; charset=utf-8' });
      res.end('<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>');
      return true;
    }
    res.writeHead(200, { 'Content-Type': 'image/svg+xml; charset=utf-8', 'Cache-Control': 'public, max-age=3600', 'X-Content-Type-Options': 'nosniff' });
    res.end(launchBadgeSvg(item));
    return true;
  }

  // Bình luận tool đã duyệt: ai cũng đọc được; chỉ đăng nhập mới được đăng/xóa
  const cmList = p.match(/^\/api\/launch\/([a-f0-9]{12})\/comments$/);
  if (m === 'GET' && cmList) {
    const item = db.launch.items.find(i => i.id === cmList[1] && i.status === 'approved');
    if (!item) return send(res, 404, { error: 'Không tìm thấy tool.' }), true;
    const me = authUser(req);
    const canDelete = c => !!me && (c.author === me || item.owner === me || canMod(me, 'comments'));
    const items = db.launch.comments.filter(c => c.item === item.id).sort((a, b) => a.created - b.created).slice(-200)
      .map(c => ({ id: c.id, author: c.author, text: c.text, created: c.created, canDelete: canDelete(c) }));
    return send(res, 200, { items }), true;
  }
  if (m === 'GET' && p === '/api/xu/config') {
    send(res, 200, {
      xuVnd: XU_VND, minXu: XU_MIN, maxXu: XU_MAX, costXu: LAUNCH_COST_XU, expireMin: XU_EXPIRE_MS / 60000, quickVnd: [10000, 20000, 50000, 100000, 250000, 500000],
      banks: XU_BANKS.map(b => ({ id: b.id, label: b.label, bin: b.bin, account: b.account, holder: b.holder, ready: !!b.account })),
    });
    return true;
  }
  if (m === 'GET' && p === '/api/launch/config') {
    send(res, 200, { costXu: LAUNCH_COST_XU, boostXu: LAUNCH_BOOST_XU, boostDays: LAUNCH_BOOST_DAYS, editXu: LAUNCH_EDIT_XU });
    return true;
  }
  const likeM = p.match(/^\/api\/launch\/([a-f0-9]{6,32})\/like$/);
  if (m === 'POST' && likeM) {
    const me = authUser(req);
    if (!me) { fail(res, 401, 'Cần đăng nhập để thả tim.'); return true; }
    const item = db.launch.items.find(i => i.id === likeM[1] && i.status === 'approved');
    if (!item) { fail(res, 404, 'Không tìm thấy tool này.'); return true; }
    item.likes = Array.isArray(item.likes) ? item.likes : [];
    const at = item.likes.indexOf(me);
    if (at >= 0) item.likes.splice(at, 1); else item.likes.push(me);
    save();
    send(res, 200, { liked: at < 0, count: item.likes.length });
    return true;
  }

  if (m === 'GET' && p === '/api/launch/approved') {
    const me = authUser(req);
    send(res, 200, { items: db.launch.items.filter(i => i.status === 'approved').sort((a, b) => (launchBoosted(b) - launchBoosted(a)) || (b.created - a.created)).slice(0, 100)
      .map(i => ({ ...launchApproved(i), likes: (i.likes || []).length, liked: !!me && (i.likes || []).includes(me), boosted: launchBoosted(i) })) });
    return true;
  }

  // Webhook từ dịch vụ báo giao dịch: tiền về đúng mã và đủ phí thì chuyển tool sang chờ duyệt
  if (m === 'POST' && p === '/api/launch/webhook') {
    const ok = launchWebhookOk(req);
    if (ok === null) { fail(res, 503, 'Máy chủ chưa cấu hình LAUNCH_WEBHOOK_KEY.'); return true; }
    if (!ok) { fail(res, 401, 'Sai khóa webhook.'); return true; }
    const b = await readBody(req);
    if (b.transferType && b.transferType !== 'in') { send(res, 200, { ok: true, matched: false }); return true; }
    const txId = clean(b.id != null ? b.id : b.referenceCode, 100);
    if (txId && db.launch.tx.includes(txId)) { send(res, 200, { ok: true, duplicate: true }); return true; }
    const content = String(b.content || b.description || '').toUpperCase().replace(/\s+/g, '');
    const amount = Number(b.transferAmount != null ? b.transferAmount : (b.amount || 0));
    const xo = db.xu.orders.find(o => o.status === 'pending' && content.includes(o.code));
    if (xo) {
      if (!(amount >= xo.amountVnd)) { send(res, 200, { ok: true, matched: false, reason: 'underpaid' }); return true; }
      xo.status = 'paid'; xo.paidAt = Date.now(); xo.txId = txId; xo.paidAmount = amount;
      xuAdd(xo.owner, xo.xu, `Nạp xu qua VietQR: +${xo.xu} xu`);
      notifyUser(xo.owner, 'DARKTOOL: đã nạp ' + xo.xu + ' xu', '<p>Bạn đã nạp thành công <b>+' + xo.xu + ' xu</b>. Cảm ơn bạn đã dùng DARKTOOL.</p>');
      if (txId) db.launch.tx.push(txId);
      save();
      send(res, 200, { ok: true, matched: true, kind: 'xu' });
      return true;
    }
    const item = db.launch.items.find(x => x.status === 'await_payment' && x.code && content.includes(x.code));
    if (!item) { send(res, 200, { ok: true, matched: false }); return true; }
    if (!(amount >= item.fee)) { send(res, 200, { ok: true, matched: false, reason: 'underpaid' }); return true; }
    item.status = 'pending_review'; item.paidAt = Date.now(); item.txId = txId; item.paidAmount = amount;
    if (txId) { db.launch.tx.push(txId); if (db.launch.tx.length > 5000) db.launch.tx = db.launch.tx.slice(-5000); }
    save();
    send(res, 200, { ok: true, matched: true });
    return true;
  }

  // Từ đây cần đăng nhập
  const me = authUser(req);
  if (!me) { fail(res, 401, 'Cần đăng nhập để dùng chức năng này.'); return true; }

  if (m === 'POST' && p === '/api/launch') {
    const b = await readBody(req, LAUNCH_BODY_MAX);
    if (db.launch.items.filter(x => x.owner === me).length >= LAUNCH_MAX_PER_USER) {
      fail(res, 400, `Mỗi tài khoản gửi tối đa ${LAUNCH_MAX_PER_USER} tool.`); return true;
    }
    const v = launchValidate(b);
    if (typeof v === 'string') { fail(res, 400, v); return true; }
    const cost = LAUNCH_COST_XU;
    if (xuBalance(me) < cost) { fail(res, 402, `Không đủ xu: cần ${cost} xu, bạn đang có ${xuBalance(me)} xu. Nạp thêm xu để đăng tool.`); return true; }
    xuSpend(me, cost, 'Đăng tool: ' + v.name);
    const id = crypto.randomBytes(6).toString('hex');
    const item = {
      id, owner: me, name: v.name, tagline: v.tagline, desc: v.desc, url: v.url, video: v.video,
      logo: saveLaunchImg(id, 'logo', v.logoImg), cats: v.cats, model: v.model,
      shots: v.shotPlan.map((img, i) => saveLaunchImg(id, 's' + i, img)),
      status: 'pending_review', code: '',
      fee: 0, costXu: cost, refunded: false, claimed: false, created: Date.now(), paidAt: 0, txId: '', reason: '',
    };
    db.launch.items.push(item);
    save();
    send(res, 201, launchPublic(item));
    return true;
  }

  if (cmList && m === 'POST') {
    const item = db.launch.items.find(i => i.id === cmList[1] && i.status === 'approved');
    if (!item) return fail(res, 404, 'Không tìm thấy tool.'), true;
    const b = await readBody(req);
    const text = clean(b.text, 500);
    if (!text) { fail(res, 400, 'Nhập nội dung bình luận.'); return true; }
    if (!rateOk(commentHits, me, 10, 60000)) { fail(res, 429, 'Bạn bình luận quá nhanh, thử lại sau ít phút.'); return true; }
    const c = { id: crypto.randomBytes(6).toString('hex'), item: item.id, author: me, text, created: Date.now() };
    db.launch.comments.push(c);
    save();
    send(res, 201, { id: c.id, author: c.author, text: c.text, created: c.created, canDelete: true });
    return true;
  }
  const cmDel = p.match(/^\/api\/launch\/comments\/([a-f0-9]{12})$/);
  if (m === 'DELETE' && cmDel) {
    const c = db.launch.comments.find(x => x.id === cmDel[1]);
    if (!c) { fail(res, 404, 'Không tìm thấy bình luận.'); return true; }
    const item = db.launch.items.find(i => i.id === c.item);
    if (!(c.author === me || (item && item.owner === me) || canMod(me, 'comments'))) { fail(res, 403, 'Bạn không có quyền xóa bình luận này.'); return true; }
    db.launch.comments = db.launch.comments.filter(x => x !== c);
    save();
    send(res, 200, { ok: true });
    return true;
  }
  if (m === 'GET' && p === '/api/xu/me') {
    const w = db.xu.wallets[me] || { xu: 0, ledger: [] };
    const orders = db.xu.orders.filter(o => o.owner === me).sort((a, b) => b.created - a.created).slice(0, 20).map(xuOrderView);
    send(res, 200, { balance: w.xu, ledger: w.ledger.slice(0, 30), orders });
    return true;
  }
  if (m === 'POST' && p === '/api/xu/orders') {
    const b = await readBody(req);
    const bank = XU_BANKS.find(x => x.id === b.bank);
    if (!bank) { fail(res, 400, 'Chọn ngân hàng nhận tiền.'); return true; }
    if (!bank.account) { fail(res, 503, 'Ngân hàng này chưa được cấu hình trên máy chủ.'); return true; }
    const xu = Number(b.xu);
    if (!Number.isInteger(xu) || xu < XU_MIN || xu > XU_MAX) { fail(res, 400, `Số xu nạp từ ${XU_MIN} đến ${XU_MAX} xu.`); return true; }
    if (db.xu.orders.filter(o => o.owner === me && o.status === 'pending' && o.expires > Date.now()).length >= 5) {
      fail(res, 400, 'Bạn đang có 5 đơn chưa thanh toán. Hoàn tất hoặc chờ đơn cũ hết hạn.'); return true;
    }
    const amountVnd = xu * XU_VND;
    const order = { id: crypto.randomBytes(6).toString('hex'), owner: me, bank: bank.id, bankLabel: bank.label, bin: bank.bin,
      account: bank.account, holder: bank.holder, amountVnd, xu, code: xuCode(),
      status: 'pending', created: Date.now(), expires: Date.now() + XU_EXPIRE_MS, paidAt: 0, txId: '' };
    db.xu.orders.push(order);
    save();
    send(res, 201, xuOrderView(order));
    return true;
  }
  const xoGet = p.match(/^\/api\/xu\/orders\/([a-f0-9]{12})$/);
  if (m === 'GET' && xoGet) {
    const o = db.xu.orders.find(x => x.id === xoGet[1] && x.owner === me);
    if (!o) { fail(res, 404, 'Không tìm thấy đơn nạp.'); return true; }
    send(res, 200, xuOrderView(o));
    return true;
  }
  if (m === 'GET' && p === '/api/launch/mine') {
    send(res, 200, { items: db.launch.items.filter(x => x.owner === me).sort((a, b) => b.created - a.created).map(launchPublic) });
    return true;
  }

  let mm = p.match(/^\/api\/launch\/([a-f0-9]{12})\/claim$/);
  if (m === 'POST' && mm) {
    const item = db.launch.items.find(x => x.id === mm[1] && x.owner === me);
    if (!item) { fail(res, 404, 'Không tìm thấy tool.'); return true; }
    if (item.status !== 'await_payment') { fail(res, 400, 'Tool này không còn chờ thanh toán.'); return true; }
    item.claimed = true;
    save();
    send(res, 200, launchPublic(item));
    return true;
  }

  mm = p.match(/^\/api\/launch\/([a-f0-9]{12})$/);
  if (m === 'DELETE' && mm) {
    const item = db.launch.items.find(x => x.id === mm[1] && x.owner === me);
    if (!item) { fail(res, 404, 'Không tìm thấy tool.'); return true; }
    if (item.status !== 'approved') refundLaunch(item);
    removeLaunchImgs(item);
    db.launch.items = db.launch.items.filter(x => x !== item);
    db.launch.comments = db.launch.comments.filter(c => c.item !== item.id);
    save();
    send(res, 200, { ok: true });
    return true;
  }

  // Chủ tool: sửa thông tin. Tool đã duyệt: sửa ngay (trừ LAUNCH_EDIT_XU xu) hoặc gửi chờ admin duyệt (miễn phí, bản cũ vẫn hiển thị)
  mm = p.match(/^\/api\/launch\/([a-f0-9]{12})$/);
  if (m === 'PUT' && mm) {
    const item = db.launch.items.find(x => x.id === mm[1] && x.owner === me);
    if (!item) { fail(res, 404, 'Không tìm thấy tool.'); return true; }
    const b = await readBody(req, LAUNCH_BODY_MAX);
    const instant = item.status !== 'approved' || b.instant === true;
    if (instant && item.status === 'approved' && xuBalance(me) < LAUNCH_EDIT_XU) {
      fail(res, 402, `Không đủ xu: sửa ngay cần ${LAUNCH_EDIT_XU} xu, bạn đang có ${xuBalance(me)} xu. Có thể gửi chờ duyệt miễn phí.`); return true;
    }
    // Khi sửa, ảnh cũ được nhận diện theo bản đang chờ duyệt (nếu có) hoặc bản hiện tại
    const v = launchValidate(b, item.pending || item);
    if (typeof v === 'string') { fail(res, 400, v); return true; }
    const tag = Date.now().toString(36);
    const next = {
      name: v.name, tagline: v.tagline, desc: v.desc, url: v.url, video: v.video, cats: v.cats, model: v.model,
      logo: v.logoImg ? saveLaunchImg(item.id, 'logo-' + tag, v.logoImg) : v.logoKeep,
      shots: v.shotPlan.map((x, i) => typeof x === 'string' ? x : saveLaunchImg(item.id, 's' + i + '-' + tag, x)),
    };
    if (instant) {
      if (item.status === 'approved') xuSpend(me, LAUNCH_EDIT_XU, 'Sửa tool ngay: ' + item.name);
      applyLaunchEdit(item, next);
    } else {
      discardLaunchPending(item, [next.logo, ...next.shots]);
      item.pending = { ...next, updated: Date.now() };
    }
    save();
    send(res, 200, launchPublic(item));
    return true;
  }

  // Chủ tool: đẩy tool đã duyệt lên đầu Tool Online trong LAUNCH_BOOST_DAYS ngày
  const boostM = p.match(/^\/api\/launch\/([a-f0-9]{12})\/boost$/);
  if (m === 'POST' && boostM) {
    const item = db.launch.items.find(x => x.id === boostM[1] && x.owner === me && x.status === 'approved');
    if (!item) { fail(res, 404, 'Chỉ đẩy lên đầu được tool đã duyệt của bạn.'); return true; }
    if (!xuSpend(me, LAUNCH_BOOST_XU, 'Đẩy tool lên đầu: ' + item.name)) {
      fail(res, 402, `Không đủ xu: cần ${LAUNCH_BOOST_XU} xu, bạn đang có ${xuBalance(me)} xu.`); return true;
    }
    item.boostUntil = Math.max(Date.now(), item.boostUntil || 0) + LAUNCH_BOOST_DAYS * 86400000;
    save();
    send(res, 200, launchPublic(item));
    return true;
  }

  // Quản trị viên
  if (p.startsWith('/api/admin/launch')) {
    if (!isAdmin(me)) { fail(res, 403, 'Chỉ quản trị viên mới dùng được chức năng này.'); return true; }
    if (m === 'GET' && p === '/api/admin/launch') {
      send(res, 200, {
        items: adminQueue(),
      });
      return true;
    }
    mm = p.match(/^\/api\/admin\/launch\/([a-f0-9]{12})$/);
    if (m === 'DELETE' && mm) {
      const item = db.launch.items.find(x => x.id === mm[1]);
      if (!item) { fail(res, 404, 'Không tìm thấy tool.'); return true; }
      if (item.status !== 'approved') refundLaunch(item);
      discardLaunchPending(item);
      removeLaunchImgs(item);
      db.launch.items = db.launch.items.filter(x => x !== item);
      db.launch.comments = db.launch.comments.filter(c => c.item !== item.id);
      notifyUser(item.owner, 'DARKTOOL: tool của bạn đã bị gỡ', `<p>Tool <b>${eh(item.name)}</b> đã bị quản trị viên gỡ khỏi DARKTOOL.</p>${item.status !== 'approved' ? '<p>Xu đã được hoàn lại.</p>' : ''}`);
      save();
      send(res, 200, { ok: true });
      return true;
    }
    mm = p.match(/^\/api\/admin\/launch\/([a-f0-9]{12})\/decide$/);
    if (m === 'POST' && mm) {
      const b = await readBody(req);
      const item = db.launch.items.find(x => x.id === mm[1]);
      if (!item) { fail(res, 404, 'Không tìm thấy tool.'); return true; }
      if (b.decision === 'mark_paid') {
        if (item.status !== 'await_payment') { fail(res, 400, 'Tool không ở trạng thái chờ thanh toán.'); return true; }
        item.status = 'pending_review'; item.paidAt = Date.now(); item.txId = 'thu-cong:' + me;
        save();
        send(res, 200, launchPublic(item));
        return true;
      }
      if (item.status === 'approved' && item.pending) {
        if (b.decision === 'approve') {
          applyLaunchEdit(item, item.pending);
          notifyUser(item.owner, 'DARKTOOL: chỉnh sửa tool đã được duyệt', `<p>Bản chỉnh sửa của <b>${eh(item.name)}</b> đã được duyệt và hiển thị trong Tool Online.</p>`);
        } else if (b.decision === 'reject') {
          const why = clean(b.reason, 300);
          discardLaunchPending(item);
          notifyUser(item.owner, 'DARKTOOL: chỉnh sửa tool chưa được duyệt', `<p>Chỉnh sửa của <b>${eh(item.name)}</b> chưa được duyệt${why ? ': ' + eh(why) : '.'}</p><p>Tool vẫn hiển thị với nội dung cũ.</p>`);
        } else { fail(res, 400, 'Quyết định không hợp lệ.'); return true; }
        save();
        send(res, 200, launchPublic(item));
        return true;
      }
      if (item.status !== 'pending_review') { fail(res, 400, 'Chỉ duyệt được tool đang chờ duyệt.'); return true; }
      if (b.decision === 'approve') item.status = 'approved';
      else if (b.decision === 'reject') { item.status = 'rejected'; item.reason = clean(b.reason, 300); refundLaunch(item); }
      else { fail(res, 400, 'Quyết định không hợp lệ.'); return true; }
      item.decidedAt = Date.now();
      notifyUser(item.owner, item.status === 'approved' ? 'DARKTOOL: tool của bạn đã được duyệt' : 'DARKTOOL: tool của bạn chưa được duyệt',
        item.status === 'approved' ? `<p>Tool <b>${eh(item.name)}</b> đã được duyệt và hiển thị trong Tool Online.</p>` : `<p>Tool <b>${eh(item.name)}</b> chưa được duyệt${item.reason ? ': ' + eh(item.reason) : '.'}</p><p>Xu đã được hoàn lại.</p>`);
      save();
      send(res, 200, launchPublic(item));
      return true;
    }
  }
  return false;
}

// ---------- Máy chủ ----------
const PWA_FILES = {
  '/manifest.json': { type: 'application/manifest+json; charset=utf-8', body: JSON.stringify({ name: 'DARKTOOL', short_name: 'DARKTOOL', start_url: '/', display: 'standalone', background_color: '#0b0f1a', theme_color: '#8b5cf6', icons: [{ src: '/icon-192.png', sizes: '192x192', type: 'image/png' }, { src: '/icon-512.png', sizes: '512x512', type: 'image/png' }] }) },
  '/sw.js': { type: 'application/javascript; charset=utf-8', body: "self.addEventListener('install', e => self.skipWaiting());\nself.addEventListener('activate', e => e.waitUntil(self.clients.claim()));\nself.addEventListener('fetch', () => {});\n" },
  '/icon-192.png': { type: 'image/png', body: Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAIAAADdvvtQAAABY0lEQVR42u3SMQ0AAAgEsReKI/wyY4EwN6mCy6Vr4C0SYCAMhIEwEBgIA2EgDAQGwkAYCAOBgTAQBsJAYCAMhIEwEAYCA2EgDISBwEAYCANhIDAQBsJAGAgMhIEwEAbCQGAgDISBMBAYCANhIAwEBsJAGAgDgYEwEAbCQGAgDISBMBAGAgNhIAyEgcBAGAgDYSAwEAbCQBgIDISBMBAGwkBgIAyEgTAQGAgDYSAMBAbCQBgIA4GBMBAGwkAYCAyEgTAQBgIDYSAMhIHAQBgIA2EgMBAGwkAYCAyEgTAQBsJAYCAMhIEwEBgIA2EgDAQGwkAYCAOBgTAQBsJAGAgMhIEwEAYCA2EgDISBwEAYCANhIDAQBsJAGAgDqYCBMBAGwkBgIAyEgTAQGAgDYSAMBAbCQBgIA4GBMBAGwkAYCAyEgTAQBgIDYSAMhIHAQBgIA2EgMBAGwkAYCAOBgTAQBsJAcLX+Y1+1OfFwsQAAAABJRU5ErkJggg==', 'base64') },
  '/icon-512.png': { type: 'image/png', body: Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAgAAAAIACAIAAAB7GkOtAAAFnklEQVR42u3VMQ0AAAgEsReKI/wy44GVJlVwy6VrAHgoEgAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQAYgAoABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAABqACgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAGIAEAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAAAagAoABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAIABqABgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAGAIABAGAAABgAAAYAgAEAYAAAGAAABgCAAQBgAAAYAAAGAIABAGAAABgAAAYAgAEAcLMMMW/NdPjzIAAAAABJRU5ErkJggg==', 'base64') },
};
function servePwa(res, p) { const f = PWA_FILES[p]; res.writeHead(200, { 'Content-Type': f.type, 'Cache-Control': 'public, max-age=3600' }); return res.end(f.body); }
// Ảnh viền Shop DT: đọc từ thư mục decos/ cạnh server.js, chỉ nhận tên file dạng ten_file.png
function serveDeco(req, res, name) {
  if (!/^[a-z0-9_]{2,40}\.png$/.test(name)) { res.writeHead(404); return res.end(); }
  // Viền do quản trị viên thêm nằm trong database; viền có sẵn đọc từ thư mục decos/
  const it = ((db.shop && db.shop.catalog) || []).find(x => x.id === name.slice(0, -4));
  const dm = it && it.img ? /^data:(image\/(?:png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(it.img) : null;
  if (dm) { const buf = Buffer.from(dm[2], 'base64'); res.writeHead(200, { 'Content-Type': dm[1], 'Content-Length': buf.length, 'Cache-Control': 'public, max-age=300' }); return res.end(buf); }
  const file = path.join(DIR, 'decos', name);
  fs.stat(file, (err, st) => {
    if (err || !st.isFile()) { res.writeHead(404); return res.end(); }
    res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': st.size, 'Cache-Control': 'public, max-age=86400' });
    fs.createReadStream(file).pipe(res);
  });
}
// ---------- Chống DDoS cơ bản (DARKTOOL Shield) ----------
// Giới hạn theo địa chỉ IP: số yêu cầu mỗi cửa sổ thời gian, số kết nối đồng thời, tự khóa tạm IP vi phạm nhiều lần.
// Cấu hình bằng biến môi trường (đều có giá trị mặc định):
//   SHIELD=off            tắt hoàn toàn (không nên)
//   SHIELD_MAX_REQ=100    số yêu cầu tối đa mỗi IP trong mỗi cửa sổ
//   SHIELD_WINDOW_SEC=10  độ dài cửa sổ, tính bằng giây
//   SHIELD_MAX_CONN=40    số yêu cầu đang xử lý cùng lúc tối đa của một IP
//   SHIELD_STRIKES=3      số lần vượt giới hạn trước khi bị khóa tạm
//   SHIELD_BAN_MIN=10     thời gian khóa tạm, tính bằng phút
//   TRUST_CLOUDFLARE=1    lấy IP thật từ header CF-Connecting-IP (khi web chạy sau Cloudflare)
//   TRUST_PROXY_HOPS=1    số lớp proxy tin cậy phía trước (Render, Railway... là 1; chạy trực tiếp thì đặt 0)
const envNum = (name, def, min = 1) => { const n = Number(process.env[name]); return Number.isFinite(n) && n >= min ? n : def; };
const SHIELD_ON = process.env.SHIELD !== 'off';
const SHIELD_MAX_REQ = envNum('SHIELD_MAX_REQ', 100);
const SHIELD_WINDOW_MS = envNum('SHIELD_WINDOW_SEC', 10) * 1000;
const SHIELD_MAX_CONN = envNum('SHIELD_MAX_CONN', 40);
const SHIELD_STRIKES = envNum('SHIELD_STRIKES', 3);
const SHIELD_BAN_MS = envNum('SHIELD_BAN_MIN', 10) * 60000;
const SHIELD_MAX_TRACKED = 100000; // số IP theo dõi tối đa, tránh tốn RAM khi bị tấn công bằng nhiều IP
const TRUST_CF = process.env.TRUST_CLOUDFLARE === '1';
const PROXY_HOPS = envNum('TRUST_PROXY_HOPS', 1, 0);
const shield = { ips: new Map(), blocked: 0, banned: 0, since: Date.now() };

// IP thật của người dùng. Nếu không lấy đúng IP thì mọi người sẽ bị tính chung một IP của proxy.
// ---------- Tool chuyển ảnh sang PNG: máy chủ tải ảnh hộ, trình duyệt tự chuyển sang PNG ----------
const imgDns = require('dns');
const imgNet = require('net');
const IMG_PROXY_MAX = 25 * 1048576;
const IMG_PROXY_TYPES = ['image/jpeg', 'image/png', 'image/gif', 'image/webp', 'image/bmp', 'image/avif'];
const imgProxyHits = new Map();
// Chặn địa chỉ nội bộ (localhost, mạng LAN, 169.254...) để không bị lợi dụng dò mạng nội bộ
function imgIpBlocked(ip) {
  const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);
  if (v4) {
    const a = +v4[1], b = +v4[2];
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 168 || b === 0)) ||
      (a === 198 && (b === 18 || b === 19));
  }
  const v6 = String(ip).toLowerCase();
  if (v6.startsWith('::ffff:') && /^[\d.]+$/.test(v6.slice(7))) return imgIpBlocked(v6.slice(7));
  return v6 === '::' || v6 === '::1' || /^f[cd]/.test(v6) || /^fe[89ab]/.test(v6) || v6.startsWith('ff') || v6.startsWith('::ffff:');
}
// Kiểm tra IP ngay lúc kết nối, nên đổi DNS giữa chừng cũng không vượt qua được
function imgSafeLookup(host, opts, cb) {
  imgDns.lookup(host, { all: true, family: (opts && opts.family) || 0 }, (err, list) => {
    if (err) return cb(err);
    if (!list.length || list.some(x => imgIpBlocked(x.address))) { const e = new Error('BLOCKED'); e.code = 'BLOCKED'; return cb(e); }
    if (opts && opts.all) return cb(null, list);
    cb(null, list[0].address, list[0].family);
  });
}
function imgFetch(target, left) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(target); } catch (e) { return reject(new Error('BAD_URL')); }
    if (!/^https?:$/.test(u.protocol)) return reject(new Error('BAD_URL'));
    // Địa chỉ IP viết thẳng trong link không đi qua DNS nên phải kiểm tra ở đây
    const host = u.hostname.replace(/^\[|\]$/g, '');
    if (imgNet.isIP(host) && imgIpBlocked(host)) { const e = new Error('BLOCKED'); e.code = 'BLOCKED'; return reject(e); }
    const lib = u.protocol === 'https:' ? require('https') : require('http');
    const up = lib.request(u, { method: 'GET', lookup: imgSafeLookup, headers: { 'User-Agent': 'DARKTOOL-ImgTool/1.0', Accept: 'image/*' } }, rs => {
      const st = rs.statusCode || 0;
      if (st >= 300 && st < 400 && rs.headers.location) {
        rs.resume();
        if (left <= 0) return reject(new Error('TOO_MANY_REDIRECTS'));
        let next;
        try { next = new URL(rs.headers.location, u).toString(); } catch (e) { return reject(new Error('BAD_URL')); }
        return imgFetch(next, left - 1).then(resolve, reject);
      }
      if (st !== 200) { rs.resume(); return reject(new Error('HTTP_' + st)); }
      const type = String(rs.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      if (!IMG_PROXY_TYPES.includes(type)) { rs.resume(); return reject(new Error('NOT_IMAGE')); }
      const len = Number(rs.headers['content-length']);
      if (len && len > IMG_PROXY_MAX) { rs.resume(); return reject(new Error('TOO_LARGE')); }
      const chunks = []; let size = 0;
      rs.on('data', c => { size += c.length; if (size > IMG_PROXY_MAX) { rs.destroy(); reject(new Error('TOO_LARGE')); } else chunks.push(c); });
      rs.on('end', () => { if (size <= IMG_PROXY_MAX) resolve({ type, body: Buffer.concat(chunks) }); });
      rs.on('error', reject);
    });
    up.setTimeout(15000, () => up.destroy(new Error('TIMEOUT')));
    up.on('error', reject);
    up.end();
  });
}
function clientIP(req) {
  if (TRUST_CF) {
    const cf = String(req.headers['cf-connecting-ip'] || '').trim();
    if (cf) return cf;
  }
  if (PROXY_HOPS > 0) {
    const xff = String(req.headers['x-forwarded-for'] || '').split(',').map(x => x.trim()).filter(Boolean);
    if (xff.length) return xff[Math.max(0, xff.length - PROXY_HOPS)];
  }
  return req.socket.remoteAddress || 'unknown';
}
function tooMany(res, retrySec) {
  res.writeHead(429, {
    'Content-Type': 'application/json; charset=utf-8',
    'Retry-After': String(Math.max(1, retrySec)),
    'Cache-Control': 'no-store',
    Connection: 'close',
  });
  res.end(JSON.stringify({ error: 'Bạn gửi yêu cầu quá nhanh. Vui lòng thử lại sau vài giây.' }));
  return true;
}
// Trả về true nếu yêu cầu đã bị chặn (đã trả lời xong, không xử lý tiếp)
function shieldGate(req, res) {
  if (portalSecretOk(req)) return false; // tool nạp kho nội bộ (header x-portal-secret đúng) không bị giới hạn theo IP
  const ip = clientIP(req), now = Date.now();
  let r = shield.ips.get(ip);
  if (!r) {
    if (shield.ips.size >= SHIELD_MAX_TRACKED) shield.ips.delete(shield.ips.keys().next().value);
    r = { start: now, n: 0, strikes: 0, lastStrike: 0, banUntil: 0, active: 0 };
    shield.ips.set(ip, r);
  }
  if (r.banUntil) {
    if (r.banUntil > now) { shield.blocked++; req.socket.destroy(); return true; } // IP đang bị khóa: ngắt kết nối luôn cho đỡ tốn băng thông
    r.banUntil = 0; r.strikes = 0;
  }
  if (now - r.start >= SHIELD_WINDOW_MS) { r.start = now; r.n = 0; }
  if (r.strikes && now - r.lastStrike > SHIELD_BAN_MS) r.strikes = 0;
  r.n++;
  if (r.n > SHIELD_MAX_REQ) {
    if (r.n === SHIELD_MAX_REQ + 1) { // chỉ tính một lần vi phạm cho mỗi cửa sổ
      r.strikes++; r.lastStrike = now;
      if (r.strikes >= SHIELD_STRIKES) {
        r.banUntil = now + SHIELD_BAN_MS;
        console.warn('[Shield] Khóa tạm ' + ip + ' trong ' + SHIELD_BAN_MS / 60000 + ' phút do gửi quá nhiều yêu cầu.');
      }
    }
    shield.blocked++;
    return tooMany(res, Math.ceil((r.start + SHIELD_WINDOW_MS - now) / 1000));
  }
  if (r.active >= SHIELD_MAX_CONN) { shield.blocked++; return tooMany(res, 5); }
  r.active++;
  let released = false;
  res.on('close', () => { if (!released) { released = true; r.active--; } }); // 'close' xảy ra cả khi xong lẫn khi ngắt giữa chừng
  return false;
}
function shieldInfo() {
  return { on: SHIELD_ON, blocked: shield.blocked, banned: shield.banned, limit: SHIELD_MAX_REQ, windowSec: SHIELD_WINDOW_MS / 1000, since: shield.since };
}
// Dọn bộ nhớ mỗi phút: bỏ IP đã im lặng, đếm số IP đang bị khóa
setInterval(() => {
  const now = Date.now();
  let banned = 0;
  for (const [ip, r] of shield.ips) {
    if (r.banUntil > now) { banned++; continue; }
    if (r.active <= 0 && now - r.start > Math.max(SHIELD_WINDOW_MS, SHIELD_BAN_MS)) shield.ips.delete(ip);
  }
  shield.banned = banned;
  for (const [ip, list] of hits) { if (!list.some(t => now - t < 60000)) hits.delete(ip); }
}, 60000).unref();

// Tải DarkTool-Engine.exe: chỉ phục vụ đúng một file cố định trong thư mục downloads/, không liệt kê thư mục.
const ENGINE_EXE_FILE = path.join(__dirname, 'downloads', 'DarkTool-Engine.exe');
function serveEngineExe(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
  let st = null;
  try { st = fs.statSync(ENGINE_EXE_FILE); } catch (e) { st = null; }
  if (!st || !st.isFile()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Bản DarkTool-Engine.exe chưa được phát hành. Vui lòng quay lại sau.');
  }
  res.writeHead(200, {
    'Content-Type': 'application/octet-stream',
    'Content-Length': st.size,
    'Content-Disposition': 'attachment; filename="DarkTool-Engine.exe"',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'public, max-age=3600',
  });
  if (req.method === 'HEAD') return res.end();
  fs.createReadStream(ENGINE_EXE_FILE).on('error', () => res.destroy()).pipe(res);
}

// Trang tải App máy tính riêng: không cần vào trang chính, không cần ghép đôi.
const TAI_APP_HTML = `<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Tải DarkTool App máy tính</title><style>body{margin:0;font-family:system-ui,"Segoe UI",Arial,sans-serif;background:#0f1115;color:#e8eaf0;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:24px}main{max-width:560px;width:100%;background:#171a21;border:1px solid #2a2f3a;border-radius:16px;padding:28px}h1{font-size:24px;margin:0 0 8px}h2{font-size:17px;margin:20px 0 8px}p{line-height:1.6;color:#b9bfcc}.btn{display:inline-block;margin:12px 0;padding:12px 22px;border-radius:10px;background:#7c3aed;color:#fff;text-decoration:none;font-weight:600}ol{padding-left:20px;color:#b9bfcc;line-height:1.7}.note{font-size:13px;color:#8b93a5}a.back{color:#a78bfa}</style></head><body><main><h1>DarkTool App máy tính (Windows)</h1><p>Chạy trên máy để cắt, chuyển đổi và nén video bằng FFmpeg. Tải về không cần ghép đôi với web.</p><a class="btn" href="/downloads/DarkTool-Engine.exe" download="DarkTool-Engine.exe">Tải DarkTool-Engine.exe</a><h2>Cách dùng</h2><ol><li>Chạy file vừa tải. Nếu Windows hiện "Windows protected your PC", bấm More info rồi Run anyway.</li><li>Giữ cửa sổ mở. Cửa sổ sẽ hiện mã PIN 6 số.</li><li>Vào <a class="back" href="/">DarkTool</a>, mục App máy tính, nhập mã PIN để ghép đôi.</li></ol><p class="note">Yêu cầu: Windows 10 hoặc 11 (64-bit). Để xử lý video cần cài FFmpeg (C:\\ffmpeg\\bin\\ffmpeg.exe hoặc có trong PATH).</p></main></body></html>`;
function serveTaiApp(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=300' });
  return res.end(req.method === 'HEAD' ? undefined : TAI_APP_HTML);
}

const server = http.createServer(async (req, res) => {
  if (SHIELD_ON) {
    res.setHeader('X-Protected-By', 'DARKTOOL-Shield');
    if (shieldGate(req, res)) return;
  }
  const url = new URL(req.url, 'http://localhost');
  try {
    if (url.pathname === '/downloads/DarkTool-Engine.exe') return serveEngineExe(req, res);
    if (url.pathname === '/tai-app') return serveTaiApp(req, res);
    if (url.pathname.startsWith('/decos/')) return serveDeco(req, res, url.pathname.slice(7));
    if (url.pathname.startsWith('/api/')) return await handleApi(req, res, url);
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    if (PWA_FILES[url.pathname]) return servePwa(res, url.pathname);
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

server.requestTimeout = 30 * 60 * 1000; // cho phép tải file lớn lên trong tối đa 30 phút
// Chống kết nối treo (Slowloris): phải gửi xong header trong 15 giây, kết nối không hoạt động quá 60 giây sẽ bị ngắt
server.headersTimeout = 15 * 1000;
server.timeout = 60 * 1000;
server.keepAliveTimeout = 5 * 1000;
server.maxHeadersCount = 60;
server.maxConnections = envNum('SHIELD_MAX_SOCKETS', 3000);

// Sao lưu data.json khi khởi động và mỗi 24 giờ, giữ 14 bản gần nhất
backupNow();
setInterval(backupNow, 24 * 3600 * 1000).unref();

const bot = require('./discord-bot')({ db: () => db, save }); // bot Discord chạy chung
server.listen(PORT, HOST, () => {
  console.log(`DARKTOOL đang chạy tại http://${HOST}:${PORT}`);
  console.log(`Dữ liệu lưu tại: ${DATA_FILE}`);
});
