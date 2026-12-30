// Bot Discord của DarkTool, chạy chung với server.js. Không có DISCORD_BOT_TOKEN thì bot không bật.
const token = process.env.DISCORD_BOT_TOKEN;
let api = { announce: async () => 'Bot chưa bật (thiếu DISCORD_BOT_TOKEN).' };

function start(ctx) {
  const cfg = () => ctx.db().botCfg || {};
  const { Client, GatewayIntentBits, Events, ChannelType, PermissionFlagsBits: P,
    ActionRowBuilder, ButtonBuilder, ButtonStyle, MessageFlags } = require('discord.js');
  const client = new Client({ intents: [GatewayIntentBits.Guilds, GatewayIntentBits.GuildMessages, GatewayIntentBits.MessageContent] });
  const staff = () => cfg().staffRole || process.env.DISCORD_STAFF_ROLE_ID || '';
  const opening = new Set();
  const replies = {
    web: 'DarkTool: https://darktool-ivory.vercel.app',
    hotro: 'Tham gia Discord hỗ trợ: https://discord.gg/zYYtB7ky2b\nHoặc gõ /ticket để mở kênh hỗ trợ riêng.',
  };

  client.once(Events.ClientReady, async () => {
    await client.application.commands.set([
      { name: 'web', description: 'Link trang DarkTool' },
      { name: 'hotro', description: 'Liên hệ hỗ trợ' },
      { name: 'ping', description: 'Kiểm tra bot' },
      { name: 'traloi', description: 'Quản lý tự trả lời', dm_permission: false, default_member_permissions: String(P.ManageGuild), options: [
        { type: 1, name: 'them', description: 'Thêm hoặc sửa', options: [
          { type: 3, name: 'tukhoa', description: 'Từ khóa', required: true, max_length: 50 },
          { type: 3, name: 'noidung', description: 'Bot sẽ trả lời', required: true, max_length: 1000 }] },
        { type: 1, name: 'xoa', description: 'Xóa một từ khóa', options: [{ type: 3, name: 'tukhoa', description: 'Từ khóa', required: true }] },
        { type: 1, name: 'danhsach', description: 'Xem các từ khóa' }] },
      { name: 'taikhoan', description: 'Xem xu và huy hiệu của bạn' },
      { name: 'ticket', description: 'Mở kênh hỗ trợ riêng', dm_permission: false },
    ]);
    console.log('Bot đã online: ' + client.user.tag);
    setTimeout(() => postUpdate().catch(e => console.error('Lỗi đăng cập nhật:', e.message)), 10000);
  });

  // Đăng nội dung changelog.json một lần cho mỗi "version"
  async function postUpdate() {
    let log;
    try { log = JSON.parse(require('fs').readFileSync(require('path').join(__dirname, 'changelog.json'), 'utf8').replace(/^\uFEFF/, '')); }
    catch (e) { if (e.code !== 'ENOENT') console.error('changelog.json bị lỗi:', e.message); return; }
    const db = ctx.db();
    if (!log.version || !Array.isArray(log.changes) || db.botLastVersion === log.version) return;
    const err = await api.announce(`🚀 ${log.title || 'DarkTool có cập nhật mới'}\n${log.changes.map(x => '• ' + x).join('\n')}\nhttps://darktool-ivory.vercel.app`);
    if (err) return console.error('Chưa đăng được cập nhật:', err);
    db.botLastVersion = log.version;
    ctx.save();
  }

  // Tự trả lời: lưu riêng theo từng server
  const norm = x => ' ' + String(x).normalize('NFC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim() + ' ';
  const rules = guildId => ((ctx.db().botReplies || {})[guildId] || []);
  const lastReply = new Map();

  async function autoReply(i) {
    const say = content => i.reply({ content: content.slice(0, 1900), flags: MessageFlags.Ephemeral, allowedMentions: { parse: [] } });
    if (!i.memberPermissions.has(P.ManageGuild)) return say('Bạn cần quyền Quản lý server.');
    const sub = i.options.getSubcommand(), list = rules(i.guildId);
    if (sub === 'danhsach') return say(list.map(r => `• ${r.key} → ${r.text}`).join('\n') || 'Chưa có từ khóa nào.');
    const word = norm(i.options.getString('tukhoa')).trim();
    if (!word) return say('Từ khóa cần có chữ hoặc số.');
    const rest = list.filter(r => r.key !== word);
    if (sub === 'them' && rest.length >= 100) return say('Đã đủ 100 từ khóa.');
    if (sub === 'xoa' && rest.length === list.length) return say('Không tìm thấy từ khóa này.');
    if (sub === 'them') rest.push({ key: word, text: i.options.getString('noidung') });
    const db = ctx.db();
    db.botReplies = { ...(db.botReplies || {}), [i.guildId]: rest };
    ctx.save();
    return say(sub === 'them' ? `Đã lưu. Khi ai nhắn "${word}", bot sẽ trả lời.` : `Đã xóa "${word}".`);
  }

  client.on(Events.MessageCreate, async m => {
    try {
      if (m.author.bot || !m.guildId) return;
      const text = norm(m.content);
      const hit = rules(m.guildId).find(r => text.includes(' ' + r.key + ' '));
      if (!hit || Date.now() - (lastReply.get(m.channelId) || 0) < 5000) return; // chống spam: 5 giây mỗi kênh
      lastReply.set(m.channelId, Date.now());
      await m.reply({ content: hit.text, allowedMentions: { parse: [], repliedUser: false } });
    } catch (e) {
      console.error('Lỗi tự trả lời:', e.message);
    }
  });

  async function openTicket(i) {
    await i.deferReply({ flags: MessageFlags.Ephemeral });
    const key = i.guildId + ':' + i.user.id;
    if (opening.has(key)) return i.editReply('Đang tạo ticket, đợi một chút nhé.');
    opening.add(key);
    try {
      const all = await i.guild.channels.fetch();
      const old = all.find(c => c && c.topic === 'ticket:' + i.user.id);
      if (old) return await i.editReply(`Bạn đã có ticket: ${old}`);
      const see = [P.ViewChannel, P.SendMessages, P.ReadMessageHistory];
      const overwrites = [
        { id: i.guild.roles.everyone.id, deny: [P.ViewChannel] },
        { id: i.user.id, allow: see },
        { id: client.user.id, allow: see },
      ];
      if (staff() && i.guild.roles.cache.has(staff())) overwrites.push({ id: staff(), allow: see });
      const ch = await i.guild.channels.create({
        name: 'ticket-' + i.user.username, type: ChannelType.GuildText,
        topic: 'ticket:' + i.user.id, permissionOverwrites: overwrites,
      });
      const row = new ActionRowBuilder().addComponents(
        new ButtonBuilder().setCustomId('ticket-close').setLabel('Đóng ticket').setStyle(ButtonStyle.Danger));
      await ch.send({ content: `Chào ${i.user}, bạn mô tả vấn đề ở đây nhé. Đóng ticket sẽ xóa kênh này.`, components: [row] });
      await i.editReply(`Đã tạo ticket: ${ch}`);
    } finally {
      opening.delete(key);
    }
  }

  async function account(i) {
    const db = ctx.db();
    const k = Object.keys(db.users).find(x => db.users[x].discord === i.user.id);
    const hide = { flags: MessageFlags.Ephemeral, allowedMentions: { parse: [] } };
    if (!k) return i.reply({ content: 'Chưa liên kết. Hãy vào https://darktool-ivory.vercel.app, chọn "Đăng nhập bằng Discord" (email trùng tài khoản cũ sẽ tự gắn).', ...hide });
    const u = db.users[k];
    if (u.banned) return i.reply({ content: 'Tài khoản này đã bị khóa.', ...hide });
    const wallet = ((db.xu || {}).wallets || {})[k];
    const badges = (db.badges || []).filter(b => (u.badges || []).includes(b.id)).map(b => b.name);
    await i.reply({ content: `👤 ${(u.profile && u.profile.name) || k} (${k})\n💰 Xu: ${(wallet && wallet.xu) || 0}\n🏅 Huy hiệu: ${badges.join(', ') || 'chưa có'}`, ...hide });
  }

  // Lưu tối đa 100 tin cuối của ticket, giữ 100 ticket gần nhất
  async function saveTicket(channel, closedBy) {
    const msgs = await channel.messages.fetch({ limit: 100 });
    const lines = [...msgs.values()].reverse().map(m => ({ at: m.createdTimestamp, who: m.author.username,
      text: (m.content + [...m.attachments.values()].map(a => ' [tệp: ' + a.name + ']').join('')).slice(0, 1000) }));
    const db = ctx.db();
    db.botTickets = [{ name: channel.name, closedAt: Date.now(), closedBy, lines }, ...(db.botTickets || [])].slice(0, 100);
    ctx.save();
  }

  api.announce = async text => {
    const id = cfg().announceChannel;
    if (!id) return 'Chưa đặt ID kênh thông báo.';
    if (!client.isReady()) return 'Bot chưa online.';
    try {
      const ch = await client.channels.fetch(id);
      await ch.send({ content: text.slice(0, 1900), allowedMentions: { parse: [] } });
      return '';
    } catch (e) {
      return 'Không gửi được: ' + e.message;
    }
  };

  client.on(Events.InteractionCreate, async i => {
    try {
      if (i.isButton() && i.customId === 'ticket-close') {
        const owner = i.channel.topic === 'ticket:' + i.user.id;
        if (!owner && !i.memberPermissions.has(P.ManageChannels) && !(staff() && i.member.roles.cache.has(staff())))
          return await i.reply({ content: 'Bạn không có quyền đóng ticket này.', flags: MessageFlags.Ephemeral });
        await i.reply('Đang lưu nội dung và đóng ticket...');
        await saveTicket(i.channel, i.user.username);
        return await i.channel.delete();
      }
      if (!i.isChatInputCommand()) return;
      if (i.commandName === 'ticket') {
        if (cfg().ticketsOn === false) return await i.reply({ content: 'Ticket đang tạm đóng.', flags: MessageFlags.Ephemeral });
        return await openTicket(i);
      }
      if (i.commandName === 'traloi') return await autoReply(i);
      if (i.commandName === 'taikhoan') return await account(i);
      if (i.commandName === 'hotro' && cfg().supportText) return await i.reply(cfg().supportText);
      if (i.commandName !== 'ping') return await i.reply(replies[i.commandName]);
      await i.deferReply();
      const t = Date.now();
      let web;
      try {
        const r = await fetch('https://darktool-ivory.vercel.app/api/auth/config', { signal: AbortSignal.timeout(10000) });
        web = r.ok ? `${Date.now() - t} ms` : `lỗi ${r.status}`;
      } catch { web = 'không phản hồi'; }
      await i.editReply(`🤖 Bot: ${client.ws.ping} ms\n🌐 Web: ${web}`);
    } catch (e) {
      console.error('Lỗi bot:', e.message);
      const msg = 'Bot gặp lỗi. Hãy kiểm tra bot đã có quyền Quản lý kênh chưa.';
      try { await (i.deferred ? i.editReply(msg) : i.reply({ content: msg, flags: MessageFlags.Ephemeral })); } catch {}
    }
  });

  client.on(Events.Error, e => console.error('Lỗi Discord:', e.message));
  client.login(token).catch(e => console.error('Bot không đăng nhập được:', e.message));
}

// Lỗi của bot không được làm sập web
module.exports = ctx => {
  if (token) {
    try { start(ctx); } catch (e) { console.error('Không bật được bot:', e.message); }
  }
  return api;
};
