const crypto = require('crypto');
const mongoose = require('mongoose');

const mailPortalSchema = new mongoose.Schema({
  sku: { type: String, required: true, index: true },
  title: { type: String, required: true },
  priceXu: { type: Number, required: true, min: 1 },
  codeHash: { type: String, required: true, unique: true },
  codeValue: { type: String, required: true }, // Lưu dạng mã hóa AES-256-GCM: v1:iv:tag:ciphertext (xem encryptCode)
  status: { type: String, enum: ['available', 'reserved', 'sold', 'revoked'], default: 'available', index: true },
  buyer: { type: String, default: '' },
  orderId: { type: String, default: '' },
  note: { type: String, default: '' },
  soldAt: { type: Number, default: 0 },
  createdAt: { type: Number, default: () => Date.now() },
});

const logSchema = new mongoose.Schema({
  t: { type: Number, default: () => Date.now(), index: true },
  user: { type: String, default: '' },
  action: { type: String, default: '' },
  detail: { type: String, default: '' },
});

const MailPortalItem = mongoose.models.MailPortalItem || mongoose.model('MailPortalItem', mailPortalSchema);
const MailPortalLog = mongoose.models.MailPortalLog || mongoose.model('MailPortalLog', logSchema);

// Khóa mã hóa lấy từ biến môi trường MAIL_PORTAL_KEY (chuỗi bí mật dài, giữ kín và không đổi sau khi đã nạp mã)
function portalKey() {
  const k = process.env.MAIL_PORTAL_KEY || '';
  return k.length >= 16 ? crypto.createHash('sha256').update(k).digest() : null;
}

// Dấu vân tay dùng để chống nạp trùng: HMAC có khóa, không để lộ mã nếu ai đó chỉ đọc được cột codeHash
function codeFingerprint(sku, code) {
  return crypto.createHmac('sha256', portalKey()).update(`${sku}:${code}`).digest('hex');
}

function encryptCode(plain) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', portalKey(), iv);
  const enc = Buffer.concat([c.update(String(plain), 'utf8'), c.final()]);
  return ['v1', iv.toString('base64'), c.getAuthTag().toString('base64'), enc.toString('base64')].join(':');
}

function decryptCode(stored) {
  const parts = String(stored).split(':');
  if (parts[0] !== 'v1' || parts.length !== 4) return String(stored); // dữ liệu cũ chưa mã hóa
  const d = crypto.createDecipheriv('aes-256-gcm', portalKey(), Buffer.from(parts[1], 'base64'));
  d.setAuthTag(Buffer.from(parts[2], 'base64'));
  return Buffer.concat([d.update(Buffer.from(parts[3], 'base64')), d.final()]).toString('utf8');
}

// Secret nội bộ cho tool nạp kho tự động: header x-portal-secret khớp biến MAIL_PORTAL_SECRET (tối thiểu 16 ký tự).
// Chỉ có tác dụng với POST /admin/import và GET /admin/stock; mọi route khác vẫn cần token quản trị viên.
const SECRET_ROUTES = ['/api/mail-portal/admin/import', '/api/mail-portal/admin/stock'];
function secretOk(req) {
  const want = process.env.MAIL_PORTAL_SECRET || '';
  const got = String((req.headers && req.headers['x-portal-secret']) || '');
  if (want.length < 16 || got.length !== want.length) return false;
  let path = '';
  try { path = new URL(req.url, 'http://x').pathname; } catch (e) { return false; }
  return SECRET_ROUTES.includes(path) && crypto.timingSafeEqual(Buffer.from(got), Buffer.from(want));
}

const maskCode = c => { const s = decryptCode(c); return s.slice(0, 3) + '***' + (s.length > 8 ? s.slice(-2) : ''); };
const audit = async (user, action, detail) => { try { await MailPortalLog.create({ user, action, detail: String(detail).slice(0, 300) }); } catch (e) { /* log lỗi không được làm hỏng đơn */ } };

function createMailPortalHandler(ctx) {
  const { authUser, isAdmin, readBody, send, fail, clean, xuBalance, xuSpend, xuAdd, save, openTicket } = ctx;
  const claimHits = new Map();
  const claimOk = u => { // tối đa 10 lần mua mỗi phút cho mỗi người
    const now = Date.now();
    const arr = (claimHits.get(u) || []).filter(t => now - t < 60000);
    if (arr.length >= 10) { claimHits.set(u, arr); return false; }
    arr.push(now); claimHits.set(u, arr);
    return true;
  };
  const itemView = x => ({ id: String(x._id), orderId: x.orderId, sku: x.sku, title: x.title, priceXu: x.priceXu, buyer: x.buyer, status: x.status, note: x.note || '', soldAt: x.soldAt, code: maskCode(x.codeValue) });
  const findItem = async id => { try { return await MailPortalItem.findById(String(id)).lean(); } catch (e) { return null; } };

  return async function handleMailPortalApi(req, res, url) {
    const p = url.pathname;
    const m = req.method;
    if (!p.startsWith('/api/mail-portal')) return false;

    // 1. Xem danh sách gói & tồn kho (công khai)
    if (m === 'GET' && p === '/api/mail-portal/packages') {
      const rows = await MailPortalItem.aggregate([
        {
          $group: {
            _id: '$sku',
            title: { $first: '$title' },
            priceXu: { $first: '$priceXu' },
            stock: { $sum: { $cond: [{ $eq: ['$status', 'available'] }, 1, 0] } },
          },
        },
        { $sort: { _id: 1 } },
      ]);
      send(res, 200, {
        items: rows.map(r => ({ sku: r._id, title: r.title, priceXu: r.priceXu, stock: r.stock })),
      });
      return true;
    }

    const sys = secretOk(req); // tool nạp kho nội bộ
    const me = sys ? 'system' : authUser(req);
    if (!me) {
      fail(res, 401, 'Cần đăng nhập.');
      return true;
    }
    if (p.startsWith('/api/mail-portal/admin/') && !sys && !isAdmin(me)) {
      fail(res, 403, 'Chỉ quản trị viên.');
      return true;
    }
    if (!portalKey()) {
      fail(res, 503, 'Mail Portal chưa có khóa mã hóa (đặt biến MAIL_PORTAL_KEY, tối thiểu 16 ký tự).');
      return true;
    }

    // 2. Admin nạp lô mã/voucher nội bộ vào kho
    if (m === 'POST' && p === '/api/mail-portal/admin/import') {
      const b = await readBody(req);
      const sku = clean(b.sku, 40).toLowerCase();
      const title = clean(b.title, 120);
      const priceXu = Math.round(Number(b.priceXu));
      const codes = Array.isArray(b.codes) ? b.codes.map(x => clean(x, 200)).filter(Boolean) : [];
      if (!sku || !title || !Number.isFinite(priceXu) || priceXu < 1 || !codes.length || codes.length > 500) {
        fail(res, 400, 'Dữ liệu nạp kho không hợp lệ (tối đa 500 mã/lần).');
        return true;
      }

      let inserted = 0;
      for (const codeValue of codes) {
        const codeHash = codeFingerprint(sku, codeValue);
        try {
          await MailPortalItem.create({ sku, title, priceXu, codeHash, codeValue: encryptCode(codeValue) });
          inserted++;
        } catch (e) {
          if (e && e.code !== 11000) throw e; // bỏ qua mã trùng
        }
      }
      await audit(me, 'import', `${sku}: +${inserted}/${codes.length} mã, giá ${priceXu} xu`);
      send(res, 201, { ok: true, sku, inserted });
      return true;
    }

    // 3. Cấp phát mã theo số lượng (chống cấp trùng + hoàn xu nếu thiếu kho)
    if (m === 'POST' && p === '/api/mail-portal/claim') {
      const b = await readBody(req);
      const sku = clean(b.sku, 40).toLowerCase();
      const qty = Math.round(Number(b.quantity));
      if (!sku || !Number.isInteger(qty) || qty < 1 || qty > 20) {
        fail(res, 400, 'SKU hoặc số lượng (1–20) không hợp lệ.');
        return true;
      }
      if (!claimOk(me)) { fail(res, 429, 'Bạn mua quá nhanh, chờ một chút rồi thử lại.'); return true; }

      const sample = await MailPortalItem.findOne({ sku, status: 'available' }).lean();
      if (!sample) { fail(res, 409, 'Gói này đã hết mã.'); return true; }

      const totalXu = sample.priceXu * qty;
      if (xuBalance(me) < totalXu) {
        fail(res, 402, `Không đủ xu: cần ${totalXu} xu, hiện có ${xuBalance(me)} xu.`);
        return true;
      }

      const spent = xuSpend(me, totalXu, `Cấp mã ${sku} x${qty}`);
      if (!spent) { fail(res, 402, 'Không thể trừ xu.'); return true; }

      const orderId = 'MP-' + crypto.randomBytes(5).toString('hex').toUpperCase();
      const claimed = [];
      const now = Date.now();

      for (let i = 0; i < qty; i++) {
        const doc = await MailPortalItem.findOneAndUpdate(
          { sku, status: 'available' },
          { $set: { status: 'reserved', buyer: me, orderId, soldAt: now } },
          { sort: { _id: 1 }, returnDocument: 'after' }
        );
        if (!doc) break;
        claimed.push(doc);
      }

      if (claimed.length < qty) {
        // Trả lại các mã đã giữ tạm và hoàn toàn bộ xu
        const ids = claimed.map(d => d._id);
        if (ids.length) {
          await MailPortalItem.updateMany(
            { _id: { $in: ids }, orderId },
            { $set: { status: 'available', buyer: '', orderId: '', soldAt: 0 } }
          );
        }
        xuAdd(me, totalXu, `Hoàn xu do không đủ mã (${orderId})`);
        save();
        fail(res, 409, 'Không đủ mã trong kho, đã hoàn xu.');
        return true;
      }

      await MailPortalItem.updateMany(
        { _id: { $in: claimed.map(d => d._id) }, orderId },
        { $set: { status: 'sold' } }
      );
      save();
      await audit(me, 'claim', `${orderId}: ${sku} x${qty}, ${totalXu} xu`);

      send(res, 201, {
        orderId,
        sku,
        quantity: claimed.length,
        totalXu,
        codes: claimed.map(d => decryptCode(d.codeValue)),
      });
      return true;
    }

    // 4. Lịch sử mã đã nhận của chính user
    if (m === 'GET' && p === '/api/mail-portal/mine') {
      const items = await MailPortalItem.find({ buyer: me, status: 'sold' })
        .sort({ soldAt: -1 })
        .limit(100)
        .lean();
      send(res, 200, {
        items: items.map(x => ({
          id: String(x._id),
          orderId: x.orderId,
          sku: x.sku,
          title: x.title,
          codeValue: decryptCode(x.codeValue),
          soldAt: x.soldAt,
        })),
      });
      return true;
    }

    // 5. Người mua báo mã lỗi: tạo ticket hỗ trợ kèm mã đơn để quản trị viên đổi mã hoặc hoàn xu
    if (m === 'POST' && p === '/api/mail-portal/report') {
      const b = await readBody(req);
      const it = await findItem(b.itemId);
      if (!it || it.buyer !== me || it.status !== 'sold') { fail(res, 404, 'Không tìm thấy mã này trong đơn của bạn.'); return true; }
      const note = clean(b.note, 500) || 'Mã không dùng được.';
      if (typeof openTicket !== 'function') { fail(res, 501, 'Chưa bật hệ thống ticket.'); return true; }
      const r = openTicket(me, `Báo mã lỗi ${it.orderId}`, `Đơn: ${it.orderId}\nGói: ${it.title} (${it.sku})\nMã số: ${String(it._id)}\nLý do: ${note}`, 'tool');
      if (!r.ok) { fail(res, 400, r.error); return true; }
      await audit(me, 'report', `${it.orderId} / ${String(it._id)}`);
      send(res, 201, { ok: true, ticket: r.id });
      return true;
    }

    // ----- Quản trị kho -----
    // Tồn kho theo gói và trạng thái
    if (m === 'GET' && p === '/api/mail-portal/admin/stock') {
      const rows = await MailPortalItem.find({}).lean();
      const g = {};
      rows.forEach(r => {
        const x = g[r.sku] || (g[r.sku] = { sku: r.sku, title: r.title, priceXu: r.priceXu, available: 0, sold: 0, reserved: 0, revoked: 0 });
        x[r.status] = (x[r.status] || 0) + 1;
      });
      send(res, 200, { items: Object.values(g).sort((a, b) => (a.sku < b.sku ? -1 : 1)) });
      return true;
    }

    // Thu hồi mã chưa bán của một gói (quantity bỏ trống = thu hồi tất cả mã còn trong kho)
    if (m === 'POST' && p === '/api/mail-portal/admin/revoke') {
      const b = await readBody(req);
      const sku = clean(b.sku, 40).toLowerCase();
      const n = b.quantity === undefined || b.quantity === '' ? Infinity : Math.round(Number(b.quantity));
      if (!sku || !(n >= 1)) { fail(res, 400, 'Nhập SKU và số lượng cần thu hồi hợp lệ.'); return true; }
      const avail = await MailPortalItem.find({ sku, status: 'available' }).sort({ _id: -1 }).limit(Number.isFinite(n) ? n : 100000).lean();
      if (!avail.length) { fail(res, 409, 'Gói này không còn mã trong kho để thu hồi.'); return true; }
      await MailPortalItem.updateMany({ _id: { $in: avail.map(x => x._id) }, status: 'available' }, { $set: { status: 'revoked', note: 'Thu hồi bởi quản trị viên' } });
      await audit(me, 'revoke', `${sku}: ${avail.length} mã`);
      send(res, 200, { ok: true, sku, revoked: avail.length });
      return true;
    }

    // Tra cứu đơn theo mã đơn (MP-...) hoặc theo tên người mua
    if (m === 'GET' && p === '/api/mail-portal/admin/orders') {
      const q = clean(url.searchParams.get('q'), 40);
      if (!q) { fail(res, 400, 'Nhập mã đơn hoặc tên người mua.'); return true; }
      const filter = /^MP-/i.test(q) ? { orderId: q.toUpperCase() } : { buyer: q.toLowerCase() };
      const items = await MailPortalItem.find(filter).sort({ soldAt: -1 }).limit(50).lean();
      send(res, 200, { items: items.map(itemView) });
      return true;
    }

    // Đổi một mã đã bán sang mã mới cùng gói (mã cũ bị thu hồi, đơn và người mua giữ nguyên)
    if (m === 'POST' && p === '/api/mail-portal/admin/replace') {
      const b = await readBody(req);
      const old = await findItem(b.itemId);
      if (!old || old.status !== 'sold') { fail(res, 404, 'Không tìm thấy mã đã bán này.'); return true; }
      const reason = clean(b.reason, 200) || 'Mã lỗi';
      const fresh = await MailPortalItem.findOneAndUpdate(
        { sku: old.sku, status: 'available' },
        { $set: { status: 'sold', buyer: old.buyer, orderId: old.orderId, soldAt: Date.now(), note: `Đổi cho mã ${String(old._id)}` } },
        { sort: { _id: 1 }, returnDocument: 'after' }
      );
      if (!fresh) { fail(res, 409, 'Kho đã hết mã cùng gói để đổi. Hãy nạp thêm hoặc dùng hoàn xu.'); return true; }
      await MailPortalItem.updateMany({ _id: { $in: [old._id] } }, { $set: { status: 'revoked', note: `Đã đổi: ${reason}` } });
      await audit(me, 'replace', `${old.orderId}: ${String(old._id)} → ${String(fresh._id)} (${reason})`);
      send(res, 200, { ok: true, newItem: itemView(fresh) });
      return true;
    }

    // Hoàn xu cho một mã đã bán (mã bị thu hồi)
    if (m === 'POST' && p === '/api/mail-portal/admin/refund') {
      const b = await readBody(req);
      const old = await findItem(b.itemId);
      if (!old || old.status !== 'sold') { fail(res, 404, 'Không tìm thấy mã đã bán này.'); return true; }
      const reason = clean(b.reason, 200) || 'Mã lỗi';
      await MailPortalItem.updateMany({ _id: { $in: [old._id] } }, { $set: { status: 'revoked', note: `Đã hoàn xu: ${reason}` } });
      xuAdd(old.buyer, old.priceXu, `Hoàn xu mã lỗi (${old.orderId})`);
      save();
      await audit(me, 'refund', `${old.orderId}: ${String(old._id)}, ${old.priceXu} xu cho @${old.buyer}`);
      send(res, 200, { ok: true, refunded: old.priceXu, buyer: old.buyer });
      return true;
    }

    // Nhật ký thao tác gần đây
    if (m === 'GET' && p === '/api/mail-portal/admin/log') {
      const rows = await MailPortalLog.find({}).sort({ t: -1 }).limit(100).lean();
      send(res, 200, { items: rows.map(x => ({ t: x.t, user: x.user, action: x.action, detail: x.detail })) });
      return true;
    }

    return false;
  };
}

module.exports = { createMailPortalHandler, MailPortalItem, encryptCode, decryptCode, secretOk };
