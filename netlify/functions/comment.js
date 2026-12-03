// netlify/functions/comment.js
// Ciallo⌒★ 自建评论后端 · 无框架 · 仅依赖 pg
// 路由（全部挂在 /.netlify/functions/comment 下）：
//   GET  ?path=/1.html&page=1&pageSize=20   列表 + 阅读量
//   POST {path,nick,mail,link,content}      发评论
//   POST ?action=view  {path}               阅读量 +1
//   GET  ?action=views&path=/1.html         只取阅读量
//   POST ?action=login  {token}             校验管理员口令
//   POST ?action=delete {id,token}          删评论

const { Pool } = require('pg');

// 密码清洗：从 Neon 连接串里复制时，很容易把 user:pass@host 的那个 @ 一起带进来
// （Neon 生成的密码不会以 @ 结尾），这里顺手去掉首尾引号和尾随 @，避免因复制方式失败
const RAW_PW = String(process.env.PG_PASSWORD || '');
const PG_PW = RAW_PW.replace(/^["']|["']$/g, '').replace(/@+$/, '');
const PW_CHANGED = RAW_PW !== PG_PW;

const pool = new Pool({
  host: process.env.PG_HOST,
  port: Number(process.env.PG_PORT || 5432),
  database: process.env.PG_DB,
  user: process.env.PG_USER,
  password: PG_PW,
  ssl: process.env.PG_SSL === 'true' ? { rejectUnauthorized: false } : false,
  max: 3,
  idleTimeoutMillis: 10000,
  connectionTimeoutMillis: 8000,
});

const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const ALLOWED = (process.env.SECURE_DOMAINS || 'xierui2007.github.io')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

let schemaReady = null;
function ensureSchema() {
  if (!schemaReady) {
    schemaReady = pool.query(`
      CREATE TABLE IF NOT EXISTS blog_comment (
        id bigserial PRIMARY KEY,
        path text NOT NULL,
        nick text NOT NULL,
        mail text,
        link text,
        content text NOT NULL,
        ua text,
        ip text,
        created_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE INDEX IF NOT EXISTS blog_comment_path_idx ON blog_comment (path, id DESC);
      CREATE TABLE IF NOT EXISTS blog_pageview (
        path text PRIMARY KEY,
        views bigint NOT NULL DEFAULT 0
      );
    `).catch((e) => { schemaReady = null; throw e; });
  }
  return schemaReady;
}

function cors(event) {
  const origin = (event.headers && (event.headers.origin || event.headers.Origin)) || '';
  const ok = ALLOWED.some((d) => origin === 'https://' + d);
  return {
    'access-control-allow-origin': ok ? origin : 'https://' + (ALLOWED[0] || ''),
    'access-control-allow-methods': 'GET,POST,OPTIONS',
    'access-control-allow-headers': 'content-type',
    'access-control-max-age': '86400',
    'cache-control': 'no-store',
    'content-type': 'application/json; charset=utf-8',
  };
}

const json = (event, code, body) => ({
  statusCode: code,
  headers: cors(event),
  body: JSON.stringify(body),
});

const str = (v, n) => String(v == null ? '' : v).replace(/\s+/g, ' ').trim().slice(0, n);

function parseBody(event) {
  if (!event.body) return {};
  try {
    const raw = event.isBase64Encoded
      ? Buffer.from(event.body, 'base64').toString('utf8')
      : event.body;
    return JSON.parse(raw);
  } catch (e) {
    return {};
  }
}

function clientIp(event) {
  const h = event.headers || {};
  const fwd = h['x-forwarded-for'] || h['X-Forwarded-For'] || '';
  return String(h['x-nf-client-connection-ip'] || fwd.split(',')[0] || '').trim().slice(0, 60) || '0.0.0.0';
}

async function getViews(path) {
  const r = await pool.query('SELECT views FROM blog_pageview WHERE path = $1', [path]);
  return r.rows.length ? Number(r.rows[0].views) : 0;
}

exports.handler = async (event) => {
  const method = (event.httpMethod || 'GET').toUpperCase();
  if (method === 'OPTIONS') return { statusCode: 204, headers: cors(event), body: '' };

  const qs = event.queryStringParameters || {};
  const action = qs.action || '';

  // 诊断：不依赖数据库，用来确认环境变量是否被正确注入（?action=ping）
  if (action === 'ping') {
    const env = process.env;
    const pw = env.PG_PASSWORD || '';
    const info = {
      pooler: /-pooler\./.test(env.PG_HOST || ''),
      hostTail: (env.PG_HOST || '').split('.').slice(-3).join('.'),
      // Neon 主机名形如 ep-cool-name-123456-pooler.<region>.aws.neon.tech
      // 中段数字就是项目 ID，可与控制台右上角比对，确认没抄别的项目
      hostProject: ((env.PG_HOST || '').match(/-(\d{6,})-pooler\./) || [])[1] || null,
      hostLen: (env.PG_HOST || '').length,
      port: env.PG_PORT || null,
      db: env.PG_DB || null,
      user: env.PG_USER || null,
      passLen: pw.length,
      passCleanedLen: PG_PW.length,
      passCleaned: PW_CHANGED,
      passWrappedQuotes: /^["'].*["']$/.test(pw),
      passHasSpace: /\s/.test(pw),
      passHasAt: pw.indexOf('@') >= 0,
      passHasHash: pw.indexOf('#') >= 0,
      ssl: env.PG_SSL || null,
      adminSet: !!env.ADMIN_TOKEN,
      adminLen: (env.ADMIN_TOKEN || '').length,
      node: process.version,
    };
    try {
      await pool.query('SELECT 1 AS ok');
      info.dbConnect = 'ok';
    } catch (e) {
      info.dbConnect = 'fail';
      info.dbError = String((e && e.message) || e).slice(0, 200);
    }
    return json(event, 200, { errno: 0, data: info });
  }

  try {
    await ensureSchema();

    if (method === 'GET' && action === 'views') {
      const path = str(qs.path, 200) || '/';
      return json(event, 200, { errno: 0, data: { views: await getViews(path) } });
    }

    if (method === 'POST' && action === 'view') {
      const body = parseBody(event);
      const path = str(body.path, 200) || '/';
      const r = await pool.query(
        `INSERT INTO blog_pageview (path, views) VALUES ($1, 1)
         ON CONFLICT (path) DO UPDATE SET views = blog_pageview.views + 1
         RETURNING views`,
        [path]
      );
      return json(event, 200, { errno: 0, data: { views: Number(r.rows[0].views) } });
    }

    if (method === 'POST' && action === 'login') {
      const body = parseBody(event);
      const ok = ADMIN_TOKEN && str(body.token, 80) === ADMIN_TOKEN;
      return json(event, ok ? 200 : 401, ok ? { errno: 0, data: true } : { errno: 1, errmsg: '口令不对' });
    }

    if (method === 'POST' && action === 'delete') {
      const body = parseBody(event);
      if (!ADMIN_TOKEN || str(body.token, 80) !== ADMIN_TOKEN) {
        return json(event, 401, { errno: 1, errmsg: '没有删除权限' });
      }
      const id = Number(body.id);
      if (!id) return json(event, 400, { errno: 1, errmsg: '缺少 id' });
      await pool.query('DELETE FROM blog_comment WHERE id = $1', [id]);
      return json(event, 200, { errno: 0, data: { id } });
    }

    if (method === 'GET') {
      const path = str(qs.path, 200) || '/';
      const page = Math.max(1, parseInt(qs.page, 10) || 1);
      const size = Math.min(50, Math.max(1, parseInt(qs.pageSize, 10) || 20));
      const offset = (page - 1) * size;

      const [list, total, views] = await Promise.all([
        pool.query(
          `SELECT id, nick, link, content, created_at FROM blog_comment
           WHERE path = $1 ORDER BY id DESC LIMIT $2 OFFSET $3`,
          [path, size, offset]
        ),
        pool.query('SELECT count(*)::int AS n FROM blog_comment WHERE path = $1', [path]),
        getViews(path),
      ]);

      return json(event, 200, {
        errno: 0,
        data: {
          count: total.rows[0].n,
          page,
          pageSize: size,
          views,
          items: list.rows.map((r) => ({
            id: Number(r.id),
            nick: r.nick,
            link: r.link || '',
            content: r.content,
            createdAt: r.created_at,
          })),
        },
      });
    }

    if (method === 'POST') {
      const body = parseBody(event);
      const path = str(body.path, 200) || '/';
      const nick = str(body.nick, 24);
      const mail = str(body.mail, 80);
      const link = str(body.link, 120);
      const content = String(body.content == null ? '' : body.content).trim().slice(0, 1200);
      const ua = str((event.headers && event.headers['user-agent']) || '', 120);
      const ip = clientIp(event);

      if (!nick) return json(event, 400, { errno: 1, errmsg: '昵称不能为空' });
      if (!content) return json(event, 400, { errno: 1, errmsg: '内容不能为空' });
      if (mail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(mail)) {
        return json(event, 400, { errno: 1, errmsg: '邮箱格式看起来不对' });
      }
      if (link && !/^https?:\/\//i.test(link)) {
        return json(event, 400, { errno: 1, errmsg: '网址要以 http 开头' });
      }

      // 简单防刷：同一 IP 20 秒内只能发一条
      const recent = await pool.query(
        `SELECT count(*)::int AS n FROM blog_comment WHERE ip = $1 AND created_at > now() - interval '20 seconds'`,
        [ip]
      );
      if (recent.rows[0].n > 0) {
        return json(event, 429, { errno: 1, errmsg: '发得太快了，歇 20 秒再说' });
      }

      const r = await pool.query(
        `INSERT INTO blog_comment (path, nick, mail, link, content, ua, ip)
         VALUES ($1,$2,$3,$4,$5,$6,$7)
         RETURNING id, nick, link, content, created_at`,
        [path, nick, mail || null, link || null, content, ua, ip]
      );
      const row = r.rows[0];
      return json(event, 200, {
        errno: 0,
        data: {
          id: Number(row.id),
          nick: row.nick,
          link: row.link || '',
          content: row.content,
          createdAt: row.created_at,
        },
      });
    }

    return json(event, 405, { errno: 1, errmsg: 'method not allowed' });
  } catch (err) {
    return json(event, 500, {
      errno: 1,
      errmsg: String((err && err.message) || err).slice(0, 300),
    });
  }
};
