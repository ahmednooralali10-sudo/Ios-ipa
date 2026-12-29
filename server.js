const express = require('express');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '15mb' }));

const BRAND_NAME = 'Xxmahdi Build';
const BRAND_STAMP = 'Xxmahdi';
const ADMIN_EMAIL = 'ahmednooralali10@gmail.com';
const MAX_APPS_PER_EMAIL = 3;
const AI_DAILY_LIMIT = 15;

const GOOGLE_CLIENT_ID =
  process.env.GOOGLE_CLIENT_ID ||
  '56289806170-85ol3poev3mcg8molne811ra1i5fmuu1.apps.googleusercontent.com';
const SESSION_SECRET =
  process.env.SESSION_SECRET ||
  crypto.createHash('sha256').update(GOOGLE_CLIENT_ID + '_xxmahdi_build_v5').digest('hex');
const COOKIE_NAME = 'xxmahdi_session';
const STORE_PATH = path.join(__dirname, 'xxmahdi-store.json');

const DEFAULT_GEMINI_MODEL = process.env.GEMINI_MODEL || 'gemini-3.5';

const DEFAULT_SETTINGS = {
  maintenanceMode: false,
  maintenanceMessage: 'الخدمة متوقفة مؤقتاً للمستخدمين لأعمال تطويرية. سنعود قريباً.',
  allowApkBuilds: true,
  allowIpaBuilds: true,
  maxAppsPerEmail: MAX_APPS_PER_EMAIL,
  aiDailyLimit: AI_DAILY_LIMIT,
  geminiModel: DEFAULT_GEMINI_MODEL,
  watermarkText: BRAND_STAMP,
  defaultBranch: process.env.GITHUB_BRANCH || 'main'
};

function loadStore() {
  try {
    if (fs.existsSync(STORE_PATH)) {
      const raw = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8'));
      return {
        byUser: raw.byUser || {},
        byRun: raw.byRun || {},
        users: raw.users || {},
        audit: raw.audit || [],
        aiUsage: raw.aiUsage || {},
        settings: Object.assign({}, DEFAULT_SETTINGS, raw.settings || {})
      };
    }
  } catch {}
  return {
    byUser: {},
    byRun: {},
    users: {},
    audit: [],
    aiUsage: {},
    settings: { ...DEFAULT_SETTINGS }
  };
}

function saveStore(store) {
  try {
    fs.writeFileSync(STORE_PATH, JSON.stringify(store, null, 2));
  } catch {}
}

function pushAudit(store, actorEmail, action, target, meta = '') {
  store.audit.unshift({
    id: 'aud_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 6),
    at: new Date().toISOString(),
    actor: actorEmail,
    action,
    target,
    meta
  });
  store.audit = store.audit.slice(0, 500);
}

function getGithubConfig(store) {
  return {
    token: process.env.GITHUB_TOKEN || '',
    owner: process.env.GITHUB_OWNER || '',
    repo: process.env.GITHUB_REPO || '',
    iosWorkflow: process.env.GITHUB_WORKFLOW || 'build-ipa.yml',
    apkWorkflow: process.env.GITHUB_APK_WORKFLOW || 'build-apk.yml',
    branch: (store && store.settings && store.settings.defaultBranch) || process.env.GITHUB_BRANCH || 'main'
  };
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > -1) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function signSession(payloadObj) {
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySession(token) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.exp || Date.now() > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

function clearSessionCookie(res) {
  const isSecure = process.env.NODE_ENV === 'production' || process.env.RENDER === 'true';
  const secureFlag = isSecure ? '; Secure' : '';
  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${secureFlag}`
  );
}

function setSessionCookie(res, token) {
  const isSecure = process.env.NODE_ENV === 'production' || process.env.RENDER === 'true';
  const secureFlag = isSecure ? '; Secure' : '';
  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${7 * 24 * 3600}${secureFlag}`
  );
}

function requireAuth(req, res, next) {
  const cookies = parseCookies(req);
  const session = verifySession(cookies[COOKIE_NAME]);
  if (!session) return res.status(401).json({ error: 'يجب تسجيل الدخول بحساب قوقل أولاً.' });

  const store = loadStore();
  const dbUser = store.users[session.email];
  if (dbUser && dbUser.banned) {
    return res.status(403).json({ error: 'تم إيقاف هذا الحساب من قِبل الإدارة.' });
  }

  const isAdmin = session.email.toLowerCase() === ADMIN_EMAIL;
  req.user = {
    ...session,
    role: isAdmin ? 'admin' : (dbUser && dbUser.role === 'admin' ? 'admin' : 'user')
  };
  req.store = store;
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ error: 'هذه الصلاحية مخصصة للأدمن فقط.' });
  }
  next();
}

function normalizeUrl(raw) {
  let u = String(raw || '').trim();
  if (u.startsWith('/https://') || u.startsWith('/http://')) u = u.slice(1);
  if (u && !/^https?:\/\//i.test(u)) u = 'https://' + u;
  return u;
}

function ghHeaders(token) {
  return {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'Content-Type': 'application/json'
  };
}

function extractFileFromZipBuffer(zipBuffer, extRegex = /\.ipa$/i) {
  const EOCD_SIG = 0x06054b50;
  const CEN_SIG = 0x02014b50;
  const LOC_SIG = 0x04034b50;

  let eocdOffset = -1;
  for (let i = zipBuffer.length - 22; i >= Math.max(0, zipBuffer.length - 65557); i--) {
    if (zipBuffer.readUInt32LE(i) === EOCD_SIG) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) return null;

  const totalEntries = zipBuffer.readUInt16LE(eocdOffset + 10);
  let cdOffset = zipBuffer.readUInt32LE(eocdOffset + 16);

  for (let i = 0; i < totalEntries; i++) {
    if (cdOffset + 46 > zipBuffer.length || zipBuffer.readUInt32LE(cdOffset) !== CEN_SIG) break;
    const method = zipBuffer.readUInt16LE(cdOffset + 10);
    const compSize = zipBuffer.readUInt32LE(cdOffset + 20);
    const nameLen = zipBuffer.readUInt16LE(cdOffset + 28);
    const extraLen = zipBuffer.readUInt16LE(cdOffset + 30);
    const commentLen = zipBuffer.readUInt16LE(cdOffset + 32);
    const localHeaderOffset = zipBuffer.readUInt32LE(cdOffset + 42);
    const fileName = zipBuffer.toString('utf8', cdOffset + 46, cdOffset + 46 + nameLen);
    cdOffset += 46 + nameLen + extraLen + commentLen;

    if (extRegex.test(fileName) && !fileName.endsWith('/')) {
      if (localHeaderOffset + 30 > zipBuffer.length || zipBuffer.readUInt32LE(localHeaderOffset) !== LOC_SIG) return null;
      const locNameLen = zipBuffer.readUInt16LE(localHeaderOffset + 26);
      const locExtraLen = zipBuffer.readUInt16LE(localHeaderOffset + 28);
      const dataStart = localHeaderOffset + 30 + locNameLen + locExtraLen;
      const slice = zipBuffer.subarray(dataStart, dataStart + compSize);
      if (method === 0) return { name: path.basename(fileName), buffer: slice };
      if (method === 8) return { name: path.basename(fileName), buffer: zlib.inflateRawSync(slice) };
    }
  }
  return null;
}

function signArtifactBuffer(buf, meta = {}) {
  const hash = crypto.createHash('sha256').update(buf).digest('hex');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`${hash}:${meta.ownerEmail || ''}:${meta.appName || ''}:${BRAND_STAMP}`)
    .digest('hex');
  const trailer = Buffer.from(`\nXXMAHDI_SEAL:${JSON.stringify({ brand: BRAND_STAMP, hash, sig })}`, 'utf8');
  return {
    sealedBuffer: Buffer.concat([buf, trailer]),
    sha256: hash,
    sig
  };
}

function isOnTopicAiMessage(msg) {
  const t = String(msg || '').toLowerCase();
  const keywords = [
    'xxmahdi', 'موقع', 'تطبيق', 'ipa', 'apk', 'اندرويد', 'android', 'ios', 'ايفون',
    'بناء', 'build', 'bundle', 'package', 'أيقونة', 'ايقونة', 'icon', 'إصدار', 'اصدار',
    'version', 'صيانة', 'أدمن', 'ادمن', 'admin', 'قوقل', 'google', 'تسجيل', 'تشفير',
    'حماية', 'تعديل', 'محرر', 'log', 'سجل', 'رابط', 'url', 'webview', 'حد', '3 تطبيقات',
    'جيمناي', 'gemini', 'موديل', 'model', 'api', '3.5'
  ];
  return keywords.some(k => t.includes(k));
}

function generateFallbackAiReply(msg, settings) {
  const t = String(msg || '').toLowerCase();
  if (t.includes('apk') || t.includes('اندرويد') || t.includes('android')) {
    return `لبناء APK: اختر Android، أدخل الرابط والـ Package ID والأيقونة، وستظهر شارة ${settings.watermarkText} داخل التطبيق.`;
  }
  if (t.includes('ipa') || t.includes('ios') || t.includes('ايفون')) {
    return 'لبناء IPA: اختر iOS، تأكد من رابط HTTPS صحيح، وستظهر النسخة في قائمة تطبيقاتك فور اكتمال التشغيل.';
  }
  if (t.includes('3') || t.includes('حد')) {
    return `الحد الافتراضي هو ${settings.maxAppsPerEmail} تطبيقات لكل بريد إلكتروني ويمكن تعديله من لوحة الإدارة.`;
  }
  if (t.includes('تشفير') || t.includes('تعديل') || t.includes('حماية')) {
    return 'تُختم الحزمة ببصمة SHA-256 وتوقيع داخلي، وأي تعديل يظهر كتنبيه عبث داخل الفاحص.';
  }
  if (t.includes('صيانة')) {
    return 'وضع الصيانة يظهر للمستخدمين برسالتك المخصصة مع استمرار وصول الإدارة.';
  }
  return 'اسألني عن بناء IPA/APK، الأيقونات، Bundle ID، حدود التطبيقات، حماية الحزم، أو إعدادات الصيانة.';
}

async function askGemini(message, settings) {
  const apiKey = process.env.GEMINI_API_KEY || '';
  const model = (settings && settings.geminiModel) || DEFAULT_GEMINI_MODEL;

  if (!apiKey) {
    return { text: generateFallbackAiReply(message, settings), model, source: 'fallback' };
  }

  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
  const prompt = [
    `أجب بالعربية بوضوح واختصار عن موضوع منصة ${BRAND_NAME} (بناء IPA و APK، الأيقونات، Bundle/Package ID، الحدود، الحماية، الصيانة).`,
    `السؤال: ${message}`
  ].join('\n');

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);

  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: controller.signal,
      body: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { temperature: 0.35, maxOutputTokens: 512 }
      })
    });
    if (!res.ok) return { text: generateFallbackAiReply(message, settings), model, source: 'fallback' };
    const data = await res.json();
    const text = (data?.candidates?.[0]?.content?.parts || []).map(p => p.text || '').join('').trim();
    if (!text) return { text: generateFallbackAiReply(message, settings), model, source: 'fallback' };
    return { text, model, source: 'gemini' };
  } catch {
    return { text: generateFallbackAiReply(message, settings), model, source: 'fallback' };
  } finally {
    clearTimeout(timeout);
  }
}

app.get('/api/auth/config', (req, res) => {
  res.json({ ok: true, brand: BRAND_NAME, googleClientId: GOOGLE_CLIENT_ID, configured: Boolean(GOOGLE_CLIENT_ID) });
});

app.get('/api/public-status', (req, res) => {
  const store = loadStore();
  const cookies = parseCookies(req);
  const session = verifySession(cookies[COOKIE_NAME]);
  const isAdmin = Boolean(session && String(session.email || '').toLowerCase() === ADMIN_EMAIL);

  res.json({
    ok: true,
    brand: BRAND_NAME,
    maintenanceMode: Boolean(store.settings.maintenanceMode),
    maintenanceForCaller: Boolean(store.settings.maintenanceMode && !isAdmin),
    maintenanceMessage: store.settings.maintenanceMessage || DEFAULT_SETTINGS.maintenanceMessage
  });
});

app.post('/api/auth/google', async (req, res) => {
  try {
    const idToken = String(req.body.credential || '');
    if (!idToken) return res.status(400).json({ error: 'رمز دخول قوقل مفقود.' });

    const verifyUrl = `https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`;
    const gRes = await fetch(verifyUrl);
    if (!gRes.ok) return res.status(401).json({ error: 'تعذر التحقق من حساب قوقل.' });

    const info = await gRes.json();
    if (info.aud !== GOOGLE_CLIENT_ID || info.email_verified !== 'true') {
      return res.status(401).json({ error: 'التحقق من هوية قوقل غير مكتمل.' });
    }

    const email = String(info.email || '').toLowerCase();
    const store = loadStore();
    const prev = store.users[email] || {};
    if (prev.banned) {
      return res.status(403).json({ error: 'تم حظر هذا الحساب من قِبل الإدارة.' });
    }

    const isAdmin = email === ADMIN_EMAIL;
    const role = isAdmin ? 'admin' : (prev.role === 'admin' ? 'admin' : 'user');

    store.users[email] = {
      email,
      name: info.name || prev.name || email.split('@')[0],
      picture: info.picture || prev.picture || '',
      role,
      banned: Boolean(prev.banned),
      buildsCount: prev.buildsCount || 0,
      customQuota: typeof prev.customQuota === 'number' ? prev.customQuota : null,
      lastLogin: new Date().toISOString(),
      createdAt: prev.createdAt || new Date().toISOString()
    };
    pushAudit(store, email, 'AUTH_LOGIN', email, `role=${role}`);
    saveStore(store);

    const user = {
      sub: info.sub,
      email,
      name: store.users[email].name,
      picture: store.users[email].picture,
      role,
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000
    };

    setSessionCookie(res, signSession(user));
    res.json({ ok: true, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/logout', (req, res) => {
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/auth/me', (req, res) => {
  const cookies = parseCookies(req);
  const session = verifySession(cookies[COOKIE_NAME]);
  if (!session) return res.status(401).json({ authenticated: false });
  const store = loadStore();
  const dbUser = store.users[session.email];
  if (dbUser && dbUser.banned) return res.status(403).json({ authenticated: false, error: 'الحساب محظور.' });
  const isAdmin = session.email.toLowerCase() === ADMIN_EMAIL;
  res.json({
    authenticated: true,
    user: { ...session, role: isAdmin ? 'admin' : (dbUser?.role || 'user') }
  });
});

app.get('/api/health', requireAuth, (req, res) => {
  const cfg = getGithubConfig(req.store);
  const email = req.user.email;
  const userObj = req.store.users[email] || {};
  const quota = typeof userObj.customQuota === 'number' ? userObj.customQuota : req.store.settings.maxAppsPerEmail;
  const used = (req.store.byUser[email] || []).length;

  const today = new Date().toISOString().slice(0, 10);
  const aiUsed = (req.store.aiUsage[email] && req.store.aiUsage[email].date === today)
    ? req.store.aiUsage[email].count
    : 0;

  res.json({
    ok: true,
    brand: BRAND_NAME,
    engineReady: Boolean(cfg.token && cfg.owner && cfg.repo),
    quota: { used, limit: quota, isAdmin: req.user.role === 'admin' },
    ai: { used: aiUsed, limit: req.store.settings.aiDailyLimit, model: req.store.settings.geminiModel || DEFAULT_GEMINI_MODEL },
    settings: {
      maintenanceMode: Boolean(req.store.settings.maintenanceMode),
      maintenanceForUser: Boolean(req.store.settings.maintenanceMode && req.user.role !== 'admin'),
      maintenanceMessage: req.store.settings.maintenanceMessage,
      allowApkBuilds: Boolean(req.store.settings.allowApkBuilds),
      allowIpaBuilds: Boolean(req.store.settings.allowIpaBuilds),
      watermarkText: req.store.settings.watermarkText || BRAND_STAMP
    }
  });
});

app.post('/api/ai-chat', requireAuth, async (req, res) => {
  const store = req.store;
  const email = req.user.email;
  const message = String(req.body.message || '').trim();
  if (!message) return res.status(400).json({ error: 'اكتب رسالتك أولاً.' });

  const today = new Date().toISOString().slice(0, 10);
  const usage = store.aiUsage[email] && store.aiUsage[email].date === today
    ? store.aiUsage[email]
    : { date: today, count: 0 };

  if (!isOnTopicAiMessage(message)) {
    return res.json({
      ok: true,
      outOfScope: true,
      counted: false,
      used: usage.count,
      limit: store.settings.aiDailyLimit,
      reply: null
    });
  }

  if (req.user.role !== 'admin' && usage.count >= store.settings.aiDailyLimit) {
    return res.status(429).json({
      error: `وصلت إلى الحد اليومي (${store.settings.aiDailyLimit} رسائل).`,
      used: usage.count,
      limit: store.settings.aiDailyLimit
    });
  }

  usage.count += 1;
  store.aiUsage[email] = usage;
  saveStore(store);

  const aiResult = await askGemini(message, store.settings);

  res.json({
    ok: true,
    outOfScope: false,
    counted: true,
    used: usage.count,
    limit: store.settings.aiDailyLimit,
    model: aiResult.model,
    source: aiResult.source,
    reply: aiResult.text
  });
});

app.post('/api/build-app', requireAuth, async (req, res) => {
  try {
    const store = req.store;
    if (store.settings.maintenanceMode && req.user.role !== 'admin') {
      return res.status(503).json({ error: store.settings.maintenanceMessage || DEFAULT_SETTINGS.maintenanceMessage });
    }

    const cfg = getGithubConfig(store);
    if (!cfg.token || !cfg.owner || !cfg.repo) {
      return res.status(400).json({ error: 'إعدادات محرك البناء غير مكتملة حالياً.' });
    }

    const email = req.user.email;
    const userObj = store.users[email] || {};
    const quota = typeof userObj.customQuota === 'number' ? userObj.customQuota : store.settings.maxAppsPerEmail;
    const existingCount = (store.byUser[email] || []).length;
    if (req.user.role !== 'admin' && existingCount >= quota) {
      return res.status(403).json({ error: `لقد بلغت الحد الأقصى (${quota} تطبيقات) لهذا البريد الإلكتروني.` });
    }

    const platform = req.body.platform === 'android' ? 'android' : 'ios';
    if (platform === 'android' && !store.settings.allowApkBuilds && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'بناء APK معطل مؤقتاً من قِبل الإدارة.' });
    }
    if (platform === 'ios' && !store.settings.allowIpaBuilds && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'بناء IPA معطل مؤقتاً من قِبل الإدارة.' });
    }

    const sourceUrl = normalizeUrl(req.body.url);
    const appName = String(req.body.appName || 'WebApp').replace(/[\\/:*?"<>|]/g, '').trim() || 'WebApp';
    const bundleId = String(req.body.bundleId || 'com.xxmahdi.webapp').replace(/[^a-zA-Z0-9.-]/g, '').trim() || 'com.xxmahdi.webapp';
    const versionName = String(req.body.versionName || '1.0.0').trim() || '1.0.0';
    const buildNumber = String(req.body.buildNumber || '1').trim() || '1';
    const orientation = String(req.body.orientation || 'portrait').trim();
    const iconBase64 = String(req.body.iconBase64 || '').slice(0, 120000);

    if (!sourceUrl) return res.status(400).json({ error: 'يرجى إدخال رابط موقع صالح.' });

    const workflow = platform === 'android' ? cfg.apkWorkflow : cfg.iosWorkflow;
    const apiUrl = `https://api.github.com/repos/${cfg.owner}/${cfg.repo}/actions/workflows/${workflow}/dispatches`;

    const ghRes = await fetch(apiUrl, {
      method: 'POST',
      headers: ghHeaders(cfg.token),
      body: JSON.stringify({
        ref: cfg.branch,
        inputs: {
          app_name: appName,
          bundle_id: bundleId,
          target_url: sourceUrl,
          version_name: versionName,
          build_number: buildNumber,
          orientation,
          watermark_brand: store.settings.watermarkText || BRAND_STAMP,
          icon_base64: iconBase64
        }
      })
    });

    if (!ghRes.ok) {
      const errText = await ghRes.text();
      return res.status(ghRes.status).json({
        error: `فشل تشغيل محرك البناء (${platform}): ${ghRes.status}`,
        details: errText
      });
    }

    store.byUser[email] = store.byUser[email] || [];
    store.byUser[email].unshift({
      appName,
      bundleId,
      sourceUrl,
      platform,
      versionName,
      buildNumber,
      requestedAt: Date.now(),
      runId: null
    });
    store.byUser[email] = store.byUser[email].slice(0, 100);

    if (store.users[email]) {
      store.users[email].buildsCount = (store.users[email].buildsCount || 0) + 1;
    }
    pushAudit(store, email, 'BUILD_DISPATCH', `${platform.toUpperCase()}:${appName}`, bundleId);
    saveStore(store);

    res.json({ ok: true, message: `تم إرسال طلب بناء ${platform === 'android' ? 'APK' : 'IPA'} بنجاح.` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/runs', requireAuth, async (req, res) => {
  try {
    const store = req.store;
    const cfg = getGithubConfig(store);
    if (!cfg.token || !cfg.owner || !cfg.repo) {
      return res.json({ ok: true, runs: [] });
    }

    const isAdmin = req.user.role === 'admin';
    const scopeAll = isAdmin && req.query.scope === 'all';

    const workflows = [
      { key: 'ios', file: cfg.iosWorkflow },
      { key: 'android', file: cfg.apkWorkflow }
    ];

    const ghRuns = [];
    for (const wf of workflows) {
      const url = `https://api.github.com/repos/${cfg.owner}/${cfg.repo}/actions/workflows/${wf.file}/runs?per_page=30`;
      const r = await fetch(url, { headers: ghHeaders(cfg.token) });
      if (!r.ok) continue;
      const d = await r.json();
      for (const run of d.workflow_runs || []) ghRuns.push({ ...run, _platform: wf.key });
    }

    const entries = [];
    for (const [email, list] of Object.entries(store.byUser || {})) {
      for (const item of list) entries.push({ email, item });
    }

    for (const r of ghRuns) {
      if (store.byRun[r.id]) continue;
      const runTime = new Date(r.created_at).getTime();
      const match = entries
        .filter(e => !e.item.runId && Math.abs(runTime - e.item.requestedAt) < 900000)
        .sort((a, b) => Math.abs(runTime - a.item.requestedAt) - Math.abs(runTime - b.item.requestedAt))[0];
      if (match) {
        match.item.runId = r.id;
        store.byRun[r.id] = {
          ownerEmail: match.email,
          appName: match.item.appName,
          platform: match.item.platform,
          versionName: match.item.versionName,
          bundleId: match.item.bundleId
        };
      }
    }
    saveStore(store);

    const runs = ghRuns
      .filter(r => {
        const meta = store.byRun[r.id];
        if (scopeAll) return true;
        if (meta && meta.ownerEmail === req.user.email) return true;
        // fallback إذا أعيد تشغيل السيرفر وفُقد الربط المحلي لطلب حديث
        const ageMs = Date.now() - new Date(r.created_at).getTime();
        return !meta && (isAdmin || ageMs < 2 * 60 * 60 * 1000);
      })
      .sort((a, b) => new Date(b.created_at) - new Date(a.created_at))
      .map(r => {
        const meta = store.byRun[r.id] || {};
        return {
          id: r.id,
          appName: meta.appName || r.name || 'App',
          platform: meta.platform || r._platform,
          versionName: meta.versionName || '1.0.0',
          bundleId: meta.bundleId || '',
          ownerEmail: isAdmin ? (meta.ownerEmail || 'مرتبط تلقائياً') : undefined,
          status: r.status,
          conclusion: r.conclusion,
          created_at: r.created_at
        };
      });

    res.json({ ok: true, runs });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/download/:runId', requireAuth, async (req, res) => {
  try {
    const store = req.store;
    const cfg = getGithubConfig(store);
    const runId = String(req.params.runId || '').replace(/[^0-9]/g, '');
    const meta = store.byRun[runId];
    const isAdmin = req.user.role === 'admin';

    if (!isAdmin && meta && meta.ownerEmail && meta.ownerEmail !== req.user.email) {
      return res.status(403).json({ error: 'لا تملك صلاحية تحميل هذا التطبيق.' });
    }

    const artRes = await fetch(
      `https://api.github.com/repos/${cfg.owner}/${cfg.repo}/actions/runs/${runId}/artifacts`,
      { headers: ghHeaders(cfg.token) }
    );
    const artData = await artRes.json();
    const artifact = (artData.artifacts || []).find(a => !a.expired);
    if (!artifact) return res.status(404).json({ error: 'لا يوجد ملف جاهز بعد.' });

    const zipRes = await fetch(artifact.archive_download_url, {
      headers: { Authorization: `Bearer ${cfg.token}`, Accept: 'application/vnd.github+json' }
    });
    const zipBuf = Buffer.from(await zipRes.arrayBuffer());
    const extRegex = meta?.platform === 'android' ? /\.apk$/i : /\.ipa$/i;
    const extracted = extractFileFromZipBuffer(zipBuf, extRegex);

    const rawBuf = extracted ? extracted.buffer : zipBuf;
    const fileName = extracted ? extracted.name : `${artifact.name}.zip`;
    const sealed = signArtifactBuffer(rawBuf, meta || { ownerEmail: req.user.email, appName: artifact.name });

    pushAudit(store, req.user.email, 'DOWNLOAD_SEALED', runId, `${fileName} sha256=${sealed.sha256.slice(0, 12)}`);
    saveStore(store);

    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('X-Xxmahdi-Sha256', sealed.sha256);
    res.setHeader('X-Xxmahdi-Sig', sealed.sig);
    res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
    return res.send(sealed.sealedBuffer);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

/* ==================== ADMIN API ==================== */
app.get('/api/admin/overview', requireAuth, requireAdmin, (req, res) => {
  const store = req.store;
  const users = Object.values(store.users || {});
  res.json({
    ok: true,
    brand: BRAND_NAME,
    adminEmail: ADMIN_EMAIL,
    kpis: {
      usersCount: users.length,
      bannedCount: users.filter(u => u.banned).length,
      totalBuilds: users.reduce((sum, u) => sum + (u.buildsCount || 0), 0),
      trackedRuns: Object.keys(store.byRun || {}).length
    },
    users,
    audit: store.audit.slice(0, 150),
    settings: store.settings
  });
});

app.post('/api/admin/users/toggle-ban', requireAuth, requireAdmin, (req, res) => {
  const email = String(req.body.email || '').toLowerCase();
  if (!email || email === ADMIN_EMAIL) return res.status(400).json({ error: 'لا يمكن حظر حساب الأدمن الرئيسي.' });
  const store = req.store;
  if (!store.users[email]) return res.status(404).json({ error: 'المستخدم غير موجود.' });
  store.users[email].banned = !store.users[email].banned;
  pushAudit(store, req.user.email, store.users[email].banned ? 'USER_BAN' : 'USER_UNBAN', email);
  saveStore(store);
  res.json({ ok: true, user: store.users[email] });
});

app.post('/api/admin/users/quota', requireAuth, requireAdmin, (req, res) => {
  const email = String(req.body.email || '').toLowerCase();
  const quota = Math.max(0, Math.min(100, Number(req.body.quota ?? MAX_APPS_PER_EMAIL)));
  const store = req.store;
  if (!store.users[email]) return res.status(404).json({ error: 'المستخدم غير موجود.' });
  store.users[email].customQuota = quota;
  pushAudit(store, req.user.email, 'USER_QUOTA', email, `quota=${quota}`);
  saveStore(store);
  res.json({ ok: true, user: store.users[email] });
});

app.post('/api/admin/settings', requireAuth, requireAdmin, (req, res) => {
  const store = req.store;
  store.settings = {
    maintenanceMode: Boolean(req.body.maintenanceMode),
    maintenanceMessage: String(req.body.maintenanceMessage || DEFAULT_SETTINGS.maintenanceMessage).trim(),
    allowApkBuilds: Boolean(req.body.allowApkBuilds),
    allowIpaBuilds: Boolean(req.body.allowIpaBuilds),
    maxAppsPerEmail: Math.max(1, Math.min(50, Number(req.body.maxAppsPerEmail || MAX_APPS_PER_EMAIL))),
    aiDailyLimit: Math.max(1, Math.min(200, Number(req.body.aiDailyLimit || AI_DAILY_LIMIT))),
    geminiModel: String(req.body.geminiModel || store.settings.geminiModel || DEFAULT_GEMINI_MODEL).trim() || DEFAULT_GEMINI_MODEL,
    watermarkText: String(req.body.watermarkText || BRAND_STAMP).trim() || BRAND_STAMP,
    defaultBranch: String(req.body.defaultBranch || store.settings.defaultBranch || 'main').trim() || 'main'
  };
  pushAudit(store, req.user.email, 'SETTINGS_UPDATE', 'system', JSON.stringify(store.settings));
  saveStore(store);
  res.json({ ok: true, settings: store.settings });
});

app.post('/api/admin/runs/:runId/cancel', requireAuth, requireAdmin, async (req, res) => {
  try {
    const store = req.store;
    const cfg = getGithubConfig(store);
    const runId = String(req.params.runId || '').replace(/[^0-9]/g, '');
    const ghRes = await fetch(`https://api.github.com/repos/${cfg.owner}/${cfg.repo}/actions/runs/${runId}/cancel`, {
      method: 'POST',
      headers: ghHeaders(cfg.token)
    });
    pushAudit(store, req.user.email, 'RUN_CANCEL', runId, `status=${ghRes.status}`);
    saveStore(store);
    res.json({ ok: ghRes.ok, status: ghRes.status });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('*', (req, res) => {
  const candidate = path.join(__dirname, req.path);
  if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return res.sendFile(candidate);
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => console.log(`${BRAND_NAME} running on port ${PORT}`));
