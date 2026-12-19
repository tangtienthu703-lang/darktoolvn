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
  soldAt: { type: Number, default: 0 },
  createdAt: { type: Number, default: () => Date.now() },
});

const MailPortalItem = mongoose.models.MailPortalItem || mongoose.model('MailPortalItem', mailPortalSchema);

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

function createMailPortalHandler(ctx) {
  const { authUser, isAdmin, readBody, send, fail, clean, xuBalance, xuSpend, xuAdd, save } = ctx;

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

    const me = authUser(req);
    if (!me) {
      fail(res, 401, 'Cần đăng nhập.');
      return true;
    }
    if (!portalKey()) {
      fail(res, 503, 'Mail Portal chưa có khóa mã hóa (đặt biến MAIL_PORTAL_KEY, tối thiểu 16 ký tự).');
      return true;
    }

    // 2. Admin nạp lô mã/voucher nội bộ vào kho
    if (m === 'POST' && p === '/api/mail-portal/admin/import') {
      if (!isAdmin(me)) { fail(res, 403, 'Chỉ quản trị viên.'); return true; }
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
          orderId: x.orderId,
          sku: x.sku,
          title: x.title,
          codeValue: decryptCode(x.codeValue),
          soldAt: x.soldAt,
        })),
      });
      return true;
    }

    return false;
  };
}

module.exports = { createMailPortalHandler, MailPortalItem, encryptCode, decryptCode };
