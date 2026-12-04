// netlify/functions/comment.js
// Ciallo⌒★ 自建评论后端 · 无框架 · 仅依赖 pg
// 路由（全部挂在 /.netlify/functions/comment 下）：
//   GET  ?path=/1.html&page=1&pageSize=20   列表 + 阅读量
//   POST {path,nick,mail,link,content}      发评论
//   POST ?action=view  {path}               阅读量 +1
//   GET  ?action=views&path=/1.html         只取阅读量
//   POST ?action=login  {token}             校验管理员口令
//   POST ?action=setpass {old,next}         改管理密码（存进数据库，不必再动环境变量）
//   POST ?action=delete {id,token}          删评论
//   GET  ?action=site                       全站总访问量
//   POST ?action=siteview                   全站总访问量 +1
//   POST ?action=seed {token,site,views}    把旧的统计数字灌进来（一次性）
//   GET  ?action=memos&limit=20&offset=0&tag=&day=&q=  随笔列表 + 标签计数
//   GET  ?action=memo_days                  有随笔的日期 + 当天条数（日历打点）
//   GET  ?action=random                     随机一帧：带图随笔 + 每本书封，平分概率
//   POST ?action=memo_new  {token,body,tags,image,source,ref,meta,at}  发一则 / 同步一则
//   POST ?action=memo_edit {token,id,...}    改 / 隐藏
//   POST ?action=memo_del  {token,id}        删
//   POST ?action=memo_hide {token,source}    整个来源收起 / 放出
//   POST ?action=memo_prune {token,source,refs}  对账：源站删掉的想法，网站也删
//   POST ?action=upload {token,data,ext}     存图：有 GITHUB_TOKEN 就进仓库，否则进 Neon
//   GET  ?action=asset&id=xxx               取图（upload 存进 Neon 时用）

const crypto = require('crypto');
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
const SITE_PATH = '__site__';          /* blog_pageview 里用这一行存全站总访问量 */

/* 图片有两种存法：
   ① 配了 GITHUB_TOKEN：用 GitHub API 提交进仓库 assets/memo/，由 Pages 托管；
   ② 没配：直接存进 Neon 的 blog_asset（bytea），由 ?action=asset 读出来。
   ② 不需要任何额外配置，一张压到 200KB 的图约等于 200KB 存储。 */
const GH_TOKEN = process.env.GITHUB_TOKEN || '';
const GH_REPO = process.env.GITHUB_REPO || 'xierui2007/xierui2007.github.io';
const GH_BRANCH = process.env.GITHUB_BRANCH || 'main';
const MEMO_DIR = (process.env.MEMO_IMG_DIR || 'assets/memo').replace(/^\/+|\/+$/g, '');

const ALLOWED = (process.env.SECURE_DOMAINS || 'xierui2007.github.io')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

/* 管理密码做一层 sha256，库里不落明文。
   盐固定写在代码里就够——它不是对抗拖库的攻击面，只是防止邻居顺手看库。 */
function hashPass(p) {
  return crypto.createHash('sha256').update('ciallo::' + String(p)).digest('hex');
}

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
      CREATE TABLE IF NOT EXISTS blog_setting (
        key text PRIMARY KEY,
        value text NOT NULL
      );
      CREATE TABLE IF NOT EXISTS blog_memo (
        id bigserial PRIMARY KEY,
        body text NOT NULL DEFAULT '',
        tags text[] NOT NULL DEFAULT '{}',
        image text,
        visible boolean NOT NULL DEFAULT true,
        created_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE INDEX IF NOT EXISTS blog_memo_time_idx ON blog_memo (created_at DESC, id DESC);
      /* 外部来源（微信读书等）：source 标渠道，ref 是源内唯一 id，
         meta 存书名、作者、章节、链接这些不参与排版的附属信息。
         唯一索引保证同一个想法无论同步多少次都只进一次。 */
      ALTER TABLE blog_memo ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'manual';
      ALTER TABLE blog_memo ADD COLUMN IF NOT EXISTS ref text;
      ALTER TABLE blog_memo ADD COLUMN IF NOT EXISTS meta jsonb;
      CREATE UNIQUE INDEX IF NOT EXISTS blog_memo_src_ref_idx
        ON blog_memo (source, ref) WHERE ref IS NOT NULL;
      CREATE TABLE IF NOT EXISTS blog_asset (
        id text PRIMARY KEY,
        mime text NOT NULL,
        bytes bytea NOT NULL,
        size integer NOT NULL DEFAULT 0,
        created_at timestamptz NOT NULL DEFAULT now()
      );
    `).catch((e) => { schemaReady = null; throw e; });
  }
  return schemaReady;
}

async function getSetting(key) {
  const r = await pool.query('SELECT value FROM blog_setting WHERE key = $1', [key]);
  return r.rows.length ? r.rows[0].value : '';
}

async function setSetting(key, value) {
  await pool.query(
    `INSERT INTO blog_setting (key, value) VALUES ($1, $2)
     ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
    [key, value]
  );
}

/* 口令有两种：环境变量里的 ADMIN_TOKEN（后备），或用户在页面上自己设的密码 */
async function checkAdmin(token) {
  const t = String(token == null ? '' : token).trim().slice(0, 200);
  if (!t) return false;
  if (ADMIN_TOKEN && t === ADMIN_TOKEN) return true;
  const h = await getSetting('admin_pass');
  return !!h && h === hashPass(t);
}

function cors(event) {
  const origin = (event.headers && (event.headers.origin || event.headers.Origin)) || '';
  const ok = ALLOWED.some((d) => origin === 'https://' + d || origin === 'http://' + d) ||
    /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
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

/* 随笔的标签统一成 text[]：既接受 ["鲜食","日常"]，也接受 "鲜食, 日常 #读书" */
function normalizeTags(input) {
  let arr = [];
  if (Array.isArray(input)) arr = input;
  else arr = String(input == null ? '' : input).split(/[,，、\s#]+/);
  const seen = new Set();
  const out = [];
  for (const raw of arr) {
    const t = String(raw == null ? '' : raw).trim().replace(/^#+/, '').slice(0, 20);
    if (!t || seen.has(t)) continue;
    seen.add(t);
    out.push(t);
    if (out.length >= 12) break;
  }
  return out;
}

const memoOut = (r) => ({
  id: Number(r.id),
  body: r.body || '',
  tags: r.tags || [],
  image: r.image || '',
  visible: r.visible !== false,
  createdAt: r.created_at,
  source: r.source || 'manual',
  meta: r.meta || null,
});

/* 外部来源的 meta 不可控（书名、原文摘录都可能很长），
   逐个字段裁短再序列化，避免整体 slice 把 JSON 切坏导致 jsonb 解析失败 */
function packMeta(input) {
  let src;
  try {
    src = JSON.parse(JSON.stringify(input));
  } catch (e) {
    return null;
  }
  if (!src || typeof src !== 'object' || Array.isArray(src)) return null;

  const clip = (v, n) => String(v == null ? '' : v).replace(/\s+/g, ' ').trim().slice(0, n);
  const out = {};
  for (const k of Object.keys(src).slice(0, 20)) {
    const v = src[k];
    if (v == null) continue;
    if (typeof v === 'string') out[k] = clip(v, k === 'abstract' ? 1200 : 400);
    else if (typeof v === 'number' || typeof v === 'boolean') out[k] = v;
  }
  let s = JSON.stringify(out);
  if (s.length > 4000 && out.abstract) {
    delete out.abstract;
    s = JSON.stringify(out);
  }
  if (s.length > 4000) {
    s = JSON.stringify({
      book: out.book || '',
      author: out.author || '',
      cover: out.cover || '',
      link: out.link || '',
      kind: out.kind || '',
    });
  }
  return s.slice(0, 4000);
}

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
      ghToken: !!GH_TOKEN,
      imgMode: GH_TOKEN ? 'github' : 'neon',
      ghRepo: GH_REPO,
      ghBranch: GH_BRANCH,
      memoDir: MEMO_DIR,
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

    /* ---- 全站总访问量 ---------------------------------------------------- */
    if (method === 'GET' && action === 'site') {
      return json(event, 200, { errno: 0, data: { views: await getViews(SITE_PATH) } });
    }

    if (method === 'POST' && action === 'siteview') {
      const r = await pool.query(
        `INSERT INTO blog_pageview (path, views) VALUES ($1, 1)
         ON CONFLICT (path) DO UPDATE SET views = blog_pageview.views + 1
         RETURNING views`,
        [SITE_PATH]
      );
      return json(event, 200, { errno: 0, data: { views: Number(r.rows[0].views) } });
    }

    /* ---- 改管理密码 ------------------------------------------------------ */
    if (method === 'POST' && action === 'setpass') {
      const body = parseBody(event);
      if (!(await checkAdmin(body.old))) {
        return json(event, 401, { errno: 1, errmsg: '当前口令不对，改不了' });
      }
      const next = String(body.next == null ? '' : body.next).trim();
      if (body.clear === true) {
        /* 清掉自定义密码，退回环境变量里的 ADMIN_TOKEN */
        await pool.query("DELETE FROM blog_setting WHERE key = 'admin_pass'");
        return json(event, 200, { errno: 0, data: true });
      }
      if (next.length < 6 || next.length > 64) {
        return json(event, 400, { errno: 1, errmsg: '密码要 6 到 64 位' });
      }
      await setSetting('admin_pass', hashPass(next));
      return json(event, 200, { errno: 0, data: true });
    }

    /* ---- 一次性灌入旧统计（换掉不蒜子时用） ------------------------------ */
    if (method === 'POST' && action === 'seed') {
      const body = parseBody(event);
      if (!(await checkAdmin(body.token))) {
        return json(event, 401, { errno: 1, errmsg: '没有权限' });
      }
      const views = body.views && typeof body.views === 'object' ? body.views : {};
      let n = 0;
      for (const key of Object.keys(views)) {
        const path = str(key, 200) || '/';
        const num = Math.max(0, parseInt(views[key], 10) || 0);
        await pool.query(
          `INSERT INTO blog_pageview (path, views) VALUES ($1, $2)
           ON CONFLICT (path) DO UPDATE SET views = excluded.views`,
          [path, num]
        );
        n += 1;
      }
      if (body.site != null) {
        await pool.query(
          `INSERT INTO blog_pageview (path, views) VALUES ($1, $2)
           ON CONFLICT (path) DO UPDATE SET views = excluded.views`,
          [SITE_PATH, Math.max(0, parseInt(body.site, 10) || 0)]
        );
      }
      return json(event, 200, { errno: 0, data: { seeded: n } });
    }

    if (method === 'POST' && action === 'login') {
      const body = parseBody(event);
      const ok = await checkAdmin(body.token);
      return json(event, ok ? 200 : 401, ok ? { errno: 0, data: true } : { errno: 1, errmsg: '口令不对' });
    }

    if (method === 'POST' && action === 'delete') {
      const body = parseBody(event);
      if (!(await checkAdmin(body.token))) {
        return json(event, 401, { errno: 1, errmsg: '没有删除权限' });
      }
      const id = Number(body.id);
      if (!id) return json(event, 400, { errno: 1, errmsg: '缺少 id' });
      await pool.query('DELETE FROM blog_comment WHERE id = $1', [id]);
      return json(event, 200, { errno: 0, data: { id } });
    }

    /* ---- 随笔（碎片）---------------------------------------------------- */
    if (method === 'GET' && action === 'memos') {
      const limit = Math.min(60, Math.max(1, parseInt(qs.limit, 10) || 20));
      const offset = Math.max(0, parseInt(qs.offset, 10) || 0);
      const tag = str(qs.tag, 24);
      const day = /^\d{4}-\d{2}-\d{2}$/.test(String(qs.day || '')) ? String(qs.day) : '';
      const q = str(qs.q, 40).replace(/[%_\\]/g, ' ');

      const params = [];
      let where = 'visible = true';
      if (tag) {
        params.push(tag);
        where += ` AND $${params.length} = ANY(tags)`;
      }
      /* 日期按东八区算：库里存的是 timestamptz，直接比较 date 会差一天 */
      if (day) {
        params.push(day);
        where += ` AND (created_at AT TIME ZONE 'Asia/Shanghai')::date = $${params.length}::date`;
      }
      if (q) {
        params.push('%' + q + '%');
        where += ` AND body ILIKE $${params.length}`;
      }
      const filterVals = params.slice();
      params.push(limit, offset);

      const [list, total, allTotal, tagRows] = await Promise.all([
        pool.query(
          `SELECT id, body, tags, image, visible, created_at, source, meta FROM blog_memo
           WHERE ${where} ORDER BY created_at DESC, id DESC
           LIMIT $${params.length - 1} OFFSET $${params.length}`,
          params
        ),
        pool.query(`SELECT count(*)::int AS n FROM blog_memo WHERE ${where}`, filterVals),
        pool.query('SELECT count(*)::int AS n FROM blog_memo WHERE visible = true'),
        pool.query(
          `SELECT t AS tag, count(*)::int AS n FROM blog_memo, unnest(tags) AS t
           WHERE visible = true GROUP BY t ORDER BY n DESC, t ASC`
        ),
      ]);

      return json(event, 200, {
        errno: 0,
        data: {
          total: total.rows[0].n,
          allTotal: allTotal.rows[0].n,
          offset,
          limit,
          tag: tag || '',
          day,
          q,
          tags: tagRows.rows.map((r) => ({ tag: r.tag, n: Number(r.n) })),
          items: list.rows.map(memoOut),
        },
      });
    }

    /* 日历打点：哪些天写过、各几则 */
    if (method === 'GET' && action === 'memo_days') {
      const r = await pool.query(
        `SELECT to_char(created_at AT TIME ZONE 'Asia/Shanghai', 'YYYY-MM-DD') AS d,
                count(*)::int AS n
         FROM blog_memo WHERE visible = true
         GROUP BY d ORDER BY d DESC LIMIT 800`
      );
      return json(event, 200, {
        errno: 0,
        data: { days: r.rows.map((x) => ({ d: x.d, n: Number(x.n) })) },
      });
    }

    /* 存进 Neon 的图：原样吐回去，带一年强缓存（id 不会复用） */
    if (method === 'GET' && action === 'asset') {
      const id = str(qs.id, 40);
      if (!id) return json(event, 400, { errno: 1, errmsg: '缺少 id' });
      const r = await pool.query('SELECT mime, bytes FROM blog_asset WHERE id = $1', [id]);
      if (!r.rows.length) return json(event, 404, { errno: 1, errmsg: '没有这张图' });
      return {
        statusCode: 200,
        isBase64Encoded: true,
        headers: {
          'content-type': r.rows[0].mime || 'image/webp',
          'cache-control': 'public, max-age=31536000, immutable',
          'access-control-allow-origin': '*',
        },
        body: Buffer.from(r.rows[0].bytes).toString('base64'),
      };
    }

    /* 首页那张“随机一帧”
       ------------------------------------------------------------------
       抽签池由两类等价候选组成，一个候选 = 一张画面：
         1. 所有带图（含 gif）的随笔，一张图算一个；
         2. 每本「写过想法、且有封面」的书，整本书只算一个（书封当画面）。
       所以 20 本有想法的书 + 30 张图 = 50 个候选，每张画面 2% 概率。
       抽中某本书时，再从这本书里随机取一条想法，点进去就是那条随笔。 */
    if (method === 'GET' && action === 'random') {
      const [pick, cnt] = await Promise.all([
        pool.query(
          `WITH cand AS (
             SELECT 'memo'::text AS kind, id, ''::text AS book
             FROM blog_memo
             WHERE visible = true AND image IS NOT NULL AND image <> ''
             UNION ALL
             SELECT 'book'::text AS kind, min(id) AS id,
                    COALESCE(meta->>'book', '') AS book
             FROM blog_memo
             WHERE visible = true
               AND source = 'weread'
               AND COALESCE(meta->>'book', '') <> ''
               AND COALESCE(meta->>'cover', '') <> ''
             GROUP BY meta->>'book'
           )
           SELECT kind, id, book FROM cand ORDER BY random() LIMIT 1`
        ),
        pool.query('SELECT count(*)::int AS n FROM blog_memo WHERE visible = true'),
      ]);
      const total = cnt.rows[0].n;
      const hit = pick.rows[0] || null;
      let row = null;

      if (hit && hit.kind === 'book') {
        const one = await pool.query(
          `SELECT id, body, tags, image, visible, created_at, source, meta FROM blog_memo
           WHERE visible = true AND source = 'weread' AND COALESCE(meta->>'book', '') = $1
           ORDER BY random() LIMIT 1`,
          [hit.book]
        );
        row = one.rows[0] || null;
      } else if (hit) {
        const one = await pool.query(
          `SELECT id, body, tags, image, visible, created_at, source, meta FROM blog_memo
           WHERE id = $1`,
          [hit.id]
        );
        row = one.rows[0] || null;
      }

      /* 池子是空的（还没有任何图和书封）时，退到最新一条，用文字顶上 */
      if (!row && total) {
        const last = await pool.query(
          `SELECT id, body, tags, image, visible, created_at, source, meta FROM blog_memo
           WHERE visible = true ORDER BY created_at DESC, id DESC LIMIT 1`
        );
        row = last.rows[0] || null;
      }
      return json(event, 200, {
        errno: 0,
        data: { total, memo: row ? memoOut(row) : null },
      });
    }

    if (method === 'POST' && action === 'memo_new') {
      const body = parseBody(event);
      if (!(await checkAdmin(body.token))) {
        return json(event, 401, { errno: 1, errmsg: '口令不对' });
      }
      const text = String(body.body == null ? '' : body.body).trim().slice(0, 4000);
      const image = str(body.image, 300);
      const tags = normalizeTags(body.tags);
      if (!text && !image) {
        return json(event, 400, { errno: 1, errmsg: '写点什么，或者贴张图' });
      }
      /* 外部来源：只有同步脚本会传。source 走白名单，免得被随手塞进奇怪的值 */
      const SRC_OK = ['weread', 'bangumi', 'douban'];
      const source = SRC_OK.includes(str(body.source, 16)) ? str(body.source, 16) : 'manual';
      const ref = source === 'manual' ? null : str(body.ref, 120) || null;
      const meta = source !== 'manual' && body.meta ? packMeta(body.meta) : null;

      /* 可选：补记以前的日期（不填就是现在） */
      let when = null;
      if (body.at) {
        const d = new Date(body.at);
        if (!isNaN(d.getTime())) when = d.toISOString();
      }
      /* 同一个 source+ref 只存一条：再同步时把正文 / 原文 / 书籍信息更新成最新的，
         这样在微信读书里改了想法，网站端也跟着改；创建时间没传就保留原来的。
         manual 没有 ref，永远走插入。 */
      const r = await pool.query(
        `INSERT INTO blog_memo (body, tags, image, created_at, source, ref, meta)
         VALUES ($1, $2, $3, COALESCE($4::timestamptz, now()), $5, $6, $7::jsonb)
         ON CONFLICT (source, ref) WHERE ref IS NOT NULL
         DO UPDATE SET
           body = EXCLUDED.body,
           meta = EXCLUDED.meta,
           created_at = CASE WHEN $4::timestamptz IS NULL THEN blog_memo.created_at
                             ELSE EXCLUDED.created_at END
         RETURNING id, body, tags, image, visible, created_at, source, meta,
                   (xmax = 0) AS inserted`,
        [text, tags, image || null, when, source, ref, meta]
      );
      if (!r.rows.length) {
        return json(event, 200, {
          errno: 0,
          data: null,
          skipped: true,
          errmsg: '这条没有写进去',
        });
      }
      const saved = r.rows[0];
      return json(event, 200, {
        errno: 0,
        data: memoOut(saved),
        inserted: saved.inserted === true,
        updated: saved.inserted !== true,
      });
    }

    /* 对账：源站（微信读书）里已经删掉的想法，网站上也要撤下来。
       传当前仍然存在的 ref 列表，这个来源里不在名单上的就删。
       两重保险：refs 不能为空；删掉的量超过存量一半时直接中止，
       免得某次接口抽风拉回半截数据，把整段随笔抹了。 */
    if (method === 'POST' && action === 'memo_prune') {
      const body = parseBody(event);
      if (!(await checkAdmin(body.token))) {
        return json(event, 401, { errno: 1, errmsg: '口令不对' });
      }
      const src = str(body.source, 16);
      if (!src || src === 'manual') {
        return json(event, 400, { errno: 1, errmsg: '要指定来源' });
      }
      const refs = Array.isArray(body.refs)
        ? body.refs.map((x) => str(x, 120)).filter(Boolean).slice(0, 5000)
        : [];
      if (!refs.length) {
        return json(event, 400, { errno: 1, errmsg: 'refs 是空的，不敢删' });
      }
      const cnt = await pool.query(
        'SELECT count(*)::int AS n FROM blog_memo WHERE source = $1',
        [src]
      );
      const exist = cnt.rows[0].n;
      if (!body.force && exist > 6 && refs.length < exist * 0.5) {
        return json(event, 409, {
          errno: 1,
          errmsg: `源站只回了 ${refs.length} 条，网站上有 ${exist} 条，疑似拉取不全，已中止`,
        });
      }
      const r = await pool.query(
        `DELETE FROM blog_memo
         WHERE source = $1 AND (ref IS NULL OR NOT (ref = ANY($2::text[])))
         RETURNING id, ref, COALESCE(meta->>'book', '') AS book`,
        [src, refs]
      );
      return json(event, 200, {
        errno: 0,
        data: {
          source: src,
          removed: r.rowCount,
          ids: r.rows.map((x) => Number(x.id)),
          books: [...new Set(r.rows.map((x) => x.book).filter(Boolean))],
        },
      });
    }

    if (method === 'POST' && action === 'memo_edit') {
      const body = parseBody(event);
      if (!(await checkAdmin(body.token))) {
        return json(event, 401, { errno: 1, errmsg: '口令不对' });
      }
      const id = Number(body.id);
      if (!id) return json(event, 400, { errno: 1, errmsg: '缺少 id' });
      const sets = [];
      const vals = [];
      if (body.body !== undefined) {
        vals.push(String(body.body == null ? '' : body.body).trim().slice(0, 4000));
        sets.push(`body = $${vals.length}`);
      }
      if (body.tags !== undefined) {
        vals.push(normalizeTags(body.tags));
        sets.push(`tags = $${vals.length}`);
      }
      if (body.image !== undefined) {
        vals.push(str(body.image, 300) || null);
        sets.push(`image = $${vals.length}`);
      }
      if (body.visible !== undefined) {
        vals.push(body.visible === true || body.visible === 1 || body.visible === '1');
        sets.push(`visible = $${vals.length}`);
      }
      if (!sets.length) return json(event, 400, { errno: 1, errmsg: '没有要改的字段' });
      vals.push(id);
      const r = await pool.query(
        `UPDATE blog_memo SET ${sets.join(', ')} WHERE id = $${vals.length}
         RETURNING id, body, tags, image, visible, created_at`,
        vals
      );
      if (!r.rows.length) return json(event, 404, { errno: 1, errmsg: '没有这一则' });
      return json(event, 200, { errno: 0, data: memoOut(r.rows[0]) });
    }

    /* 整批收起 / 放出某个来源（同步进来的东西万一不想公开，一条命令全撤） */
    if (method === 'POST' && action === 'memo_hide') {
      const body = parseBody(event);
      if (!(await checkAdmin(body.token))) {
        return json(event, 401, { errno: 1, errmsg: '口令不对' });
      }
      const src = str(body.source, 16);
      const on = body.visible !== false;      /* 默认隐藏；传 visible:true 就是放回 */
      if (!src || src === 'manual') {
        return json(event, 400, { errno: 1, errmsg: '要指定来源' });
      }
      const r = await pool.query(
        'UPDATE blog_memo SET visible = $2 WHERE source = $1 RETURNING id',
        [src, on]
      );
      return json(event, 200, { errno: 0, data: { source: src, visible: on, n: r.rowCount } });
    }

    if (method === 'POST' && action === 'memo_del') {
      const body = parseBody(event);
      if (!(await checkAdmin(body.token))) {
        return json(event, 401, { errno: 1, errmsg: '口令不对' });
      }
      const id = Number(body.id);
      if (!id) return json(event, 400, { errno: 1, errmsg: '缺少 id' });
      await pool.query('DELETE FROM blog_memo WHERE id = $1', [id]);
      return json(event, 200, { errno: 0, data: { id } });
    }

    /* 图片上传：浏览器已经压成 webp，这里只负责把 base64 提交进仓库 */
    if (method === 'POST' && action === 'upload') {
      const body = parseBody(event);
      if (!(await checkAdmin(body.token))) {
        return json(event, 401, { errno: 1, errmsg: '口令不对' });
      }
      const b64 = String(body.data || '').replace(/^data:[^;,]+;base64,/, '');
      if (!b64) return json(event, 400, { errno: 1, errmsg: '没有图片数据' });
      const buf = Buffer.from(b64, 'base64');
      if (!buf.length) return json(event, 400, { errno: 1, errmsg: '图片数据是空的' });
      if (buf.length > 3.5 * 1024 * 1024) {
        return json(event, 413, { errno: 1, errmsg: '图太大了，压一下再传' });
      }
      const m = String(body.ext || 'webp').toLowerCase().match(/^(webp|png|jpe?g|gif|avif)$/);
      const ext = m ? m[0].replace('jpeg', 'jpg') : 'webp';

      /* 没有令牌就走 Neon：不依赖任何外部配置，代价是图要从函数里读出来 */
      if (!GH_TOKEN) {
        const id = Date.now().toString(36) + crypto.randomBytes(4).toString('hex');
        const mime = 'image/' + (ext === 'jpg' ? 'jpeg' : ext);
        await pool.query(
          'INSERT INTO blog_asset (id, mime, bytes, size) VALUES ($1, $2, $3, $4)',
          [id, mime, buf, buf.length]
        );
        const host = String((event.headers && (event.headers.host || event.headers.Host)) || '');
        const proto = String((event.headers && event.headers['x-forwarded-proto']) || 'https');
        const url = host
          ? `${proto}://${host}/.netlify/functions/comment?action=asset&id=${id}`
          : `?action=asset&id=${id}`;
        return json(event, 200, {
          errno: 0,
          data: { path: url, raw: url, size: buf.length, mode: 'neon' },
        });
      }

      const stamp = new Date().toISOString().slice(0, 10);
      const name = `${stamp}-${crypto.randomBytes(4).toString('hex')}.${ext}`;
      const path = `${MEMO_DIR}/${name}`;

      const res = await fetch(`https://api.github.com/repos/${GH_REPO}/contents/${path}`, {
        method: 'PUT',
        headers: {
          authorization: `Bearer ${GH_TOKEN}`,
          accept: 'application/vnd.github+json',
          'content-type': 'application/json',
          'user-agent': 'ciallo-blog',
        },
        body: JSON.stringify({
          message: `memo: ${name}`,
          content: b64,
          branch: GH_BRANCH,
        }),
      });
      const out = await res.json().catch(() => ({}));
      if (!res.ok) {
        return json(event, 502, {
          errno: 1,
          errmsg: 'GitHub 拒绝了：' + String(out.message || res.status).slice(0, 160),
        });
      }
      return json(event, 200, {
        errno: 0,
        data: {
          path,
          raw: (out.content && out.content.download_url) || '',
          size: buf.length,
        },
      });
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
