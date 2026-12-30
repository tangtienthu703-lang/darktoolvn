// Bot Discord của DarkTool, chạy chung với server.js. Không có DISCORD_BOT_TOKEN thì bot không bật.
const token = process.env.DISCORD_BOT_TOKEN;
let api = { announce: async () => 'Bot chưa bật (thiếu DISCORD_BOT_TOKEN).' };

function start(ctx) {
  const cfg = () => ctx.db().botCfg || {};
  const { Client, GatewayIntentBits, Events, ChannelType, PermissionFlagsBits: P,
    ActionRowBuilder, ButtonBuilder, ButtonStyle, MessageFlags } = require('discord.js');
  const client = new Client({ intents: [GatewayIntentBits.Guilds] });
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
      { name: 'taikhoan', description: 'Xem xu và huy hiệu của bạn' },
      { name: 'ticket', description: 'Mở kênh hỗ trợ riêng', dm_permission: false },
    ]);
    console.log('Bot đã online: ' + client.user.tag);
    setTimeout(() => postUpdate().catch(e => console.error('Lỗi đăng cập nhật:', e.message)), 10000);
  });

  // Đăng nội dung changelog.json một lần cho mỗi "version"
  async function postUpdate() {
    let log;
    try { log = JSON.parse(require('fs').readFileSync(require('path').join(__dirname, 'changelog.json'), 'utf8')); }
    catch (e) { if (e.code !== 'ENOENT') console.error('changelog.json bị lỗi:', e.message); return; }
    const db = ctx.db();
    if (!log.version || !Array.isArray(log.changes) || db.botLastVersion === log.version) return;
    const err = await api.announce(`🚀 ${log.title || 'DarkTool có cập nhật mới'}\n${log.changes.map(x => '• ' + x).join('\n')}\nhttps://darktool-ivory.vercel.app`);
    if (err) return console.error('Chưa đăng được cập nhật:', err);
    db.botLastVersion = log.version;
    ctx.save();
  }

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
