const express = require('express');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '15mb' }));

const ADMIN_EMAIL = 'ahmednooralali10@gmail.com';
const GOOGLE_CLIENT_ID =
  process.env.GOOGLE_CLIENT_ID ||
  '56289806170-85ol3poev3mcg8molne811ra1i5fmuu1.apps.googleusercontent.com';
const SESSION_SECRET =
  process.env.SESSION_SECRET ||
  crypto.createHash('sha256').update(GOOGLE_CLIENT_ID + '_apex_secret').digest('hex');
const COOKIE_NAME = 'apex_session';
const JOBS_STORE_PATH = path.join(__dirname, 'jobs-owner.json');

function loadJobsStore() {
  try {
    if (fs.existsSync(JOBS_STORE_PATH)) {
      return JSON.parse(fs.readFileSync(JOBS_STORE_PATH, 'utf8'));
    }
  } catch {}
  return { byUser: {}, byRun: {}, users: {} };
}

function saveJobsStore(store) {
  try {
    fs.writeFileSync(JOBS_STORE_PATH, JSON.stringify(store, null, 2));
  } catch {}
}

function getGithubConfig() {
  return {
    token: process.env.GITHUB_TOKEN || '',
    owner: process.env.GITHUB_OWNER || '',
    repo: process.env.GITHUB_REPO || '',
    iosWorkflow: process.env.GITHUB_WORKFLOW || 'build-ipa.yml',
    apkWorkflow: process.env.GITHUB_APK_WORKFLOW || 'build-apk.yml',
    branch: process.env.GITHUB_BRANCH || 'main'
  };
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > -1) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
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

function requireAuth(req, res, next) {
  const cookies = parseCookies(req);
  const session = verifySession(cookies[COOKIE_NAME]);
  if (!session) return res.status(401).json({ error: 'يجب تسجيل الدخول بحساب قوقل أولاً.' });
  req.user = session;
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user || String(req.user.email || '').toLowerCase() !== ADMIN_EMAIL) {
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

app.get('/api/auth/config', (req, res) => {
  res.json({
    ok: true,
    googleClientId: GOOGLE_CLIENT_ID,
    configured: Boolean(GOOGLE_CLIENT_ID)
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
    const isAdmin = email === ADMIN_EMAIL;
    const user = {
      sub: info.sub,
      email,
      name: info.name || email.split('@')[0],
      picture: info.picture || '',
      role: isAdmin ? 'admin' : 'user',
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000
    };

    const store = loadJobsStore();
    store.users[email] = {
      email,
      name: user.name,
      role: user.role,
      lastLogin: new Date().toISOString()
    };
    saveJobsStore(store);

    const signed = signSession(user);
    res.setHeader(
      'Set-Cookie',
      `${COOKIE_NAME}=${encodeURIComponent(signed)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${7 * 24 * 3600}`
    );
    res.json({ ok: true, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/logout', (req, res) => {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`);
  res.json({ ok: true });
});

app.get('/api/auth/me', (req, res) => {
  const cookies = parseCookies(req);
  const session = verifySession(cookies[COOKIE_NAME]);
  if (!session) return res.status(401).json({ authenticated: false });
  res.json({ authenticated: true, user: session });
});

app.get('/api/health', requireAuth, (req, res) => {
  const cfg = getGithubConfig();
  res.json({
    ok: true,
    githubConfigured: Boolean(cfg.token && cfg.owner && cfg.repo),
    repo: cfg.owner && cfg.repo ? `${cfg.owner}/${cfg.repo}` : null,
    iosWorkflow: cfg.iosWorkflow,
    apkWorkflow: cfg.apkWorkflow,
    branch: cfg.branch
  });
});

app.post('/api/build-app', requireAuth, async (req, res) => {
  try {
    const cfg = getGithubConfig();
    if (!cfg.token || !cfg.owner || !cfg.repo) {
      return res.status(400).json({ error: 'متغيرات GitHub غير مكتملة على Render.' });
    }

    const sourceUrl = normalizeUrl(req.body.url);
    const appName = String(req.body.appName || 'WebApp').replace(/[\\/:*?"<>|]/g, '').trim() || 'WebApp';
    const bundleId = String(req.body.bundleId || 'com.mahdi.webapp').replace(/[^a-zA-Z0-9.-]/g, '').trim() || 'com.mahdi.webapp';
    const platform = req.body.platform === 'android' ? 'android' : 'ios';
    const iconBase64 = String(req.body.iconBase64 || '').slice(0, 120000);
    const versionName = String(req.body.versionName || '1.0.0').trim() || '1.0.0';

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
          icon_base64: iconBase64
        }
      })
    });

    if (!ghRes.ok) {
      const errText = await ghRes.text();
      return res.status(ghRes.status).json({
        error: `فشل تشغيل بناء GitHub Actions (${platform}): ${ghRes.status}`,
        details: errText
      });
    }

    const store = loadJobsStore();
    const email = req.user.email;
    store.byUser[email] = store.byUser[email] || [];
    store.byUser[email].unshift({
      appName,
      bundleId,
      sourceUrl,
      platform,
      versionName,
      requestedAt: Date.now(),
      runId: null
    });
    store.byUser[email] = store.byUser[email].slice(0, 50);
    saveJobsStore(store);

    res.json({ ok: true, message: `تم إرسال طلب بناء ${platform === 'android' ? 'APK' : 'IPA'} بنجاح.` });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/runs', requireAuth, async (req, res) => {
  try {
    const cfg = getGithubConfig();
    const isAdmin = req.user.role === 'admin';
    const scopeAll = isAdmin && req.query.scope === 'all';

    const workflows = [
      { key: 'ios', file: cfg.iosWorkflow },
      { key: 'android', file: cfg.apkWorkflow }
    ];

    const ghRuns = [];
    for (const wf of workflows) {
      const url = `https://api.github.com/repos/${cfg.owner}/${cfg.repo}/actions/workflows/${wf.file}/runs?per_page=15`;
      const r = await fetch(url, { headers: ghHeaders(cfg.token) });
      if (!r.ok) continue;
      const d = await r.json();
      for (const run of d.workflow_runs || []) {
        ghRuns.push({ ...run, _platform: wf.key });
      }
    }

    const store = loadJobsStore();
    const entries = [];
    for (const [email, list] of Object.entries(store.byUser || {})) {
      for (const item of list) entries.push({ email, item });
    }

    for (const r of ghRuns) {
      if (store.byRun[r.id]) continue;
      const runTime = new Date(r.created_at).getTime();
      const match = entries
        .filter(e => !e.item.runId && Math.abs(runTime - e.item.requestedAt) < 180000)
        .sort((a, b) => Math.abs(runTime - a.item.requestedAt) - Math.abs(runTime - b.item.requestedAt))[0];
      if (match) {
        match.item.runId = r.id;
        store.byRun[r.id] = {
          ownerEmail: match.email,
          appName: match.item.appName,
          platform: match.item.platform
        };
      }
    }
    saveJobsStore(store);

    const runs = ghRuns
      .filter(r => {
        const meta = store.byRun[r.id];
        if (scopeAll) return true;
        return meta && meta.ownerEmail === req.user.email;
      })
      .sort((a, b) => new Date(b.created_at) - new Date(a.created_at))
      .map(r => {
        const meta = store.byRun[r.id] || {};
        return {
          id: r.id,
          appName: meta.appName || r.name,
          platform: meta.platform || r._platform,
          ownerEmail: isAdmin ? (meta.ownerEmail || 'غير مرتبط') : undefined,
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
    const cfg = getGithubConfig();
    const runId = String(req.params.runId || '').replace(/[^0-9]/g, '');
    const store = loadJobsStore();
    const meta = store.byRun[runId];
    const isAdmin = req.user.role === 'admin';

    if (!isAdmin && (!meta || meta.ownerEmail !== req.user.email)) {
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

    if (extracted) {
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename="${extracted.name}"`);
      return res.send(extracted.buffer);
    }

    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename="${artifact.name}.zip"`);
    res.send(zipBuf);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/admin/overview', requireAuth, requireAdmin, (req, res) => {
  const store = loadJobsStore();
  const cfg = getGithubConfig();
  res.json({
    ok: true,
    adminEmail: ADMIN_EMAIL,
    usersCount: Object.keys(store.users || {}).length,
    users: Object.values(store.users || {}),
    totalTrackedRuns: Object.keys(store.byRun || {}).length,
    config: {
      repo: `${cfg.owner}/${cfg.repo}`,
      branch: cfg.branch,
      iosWorkflow: cfg.iosWorkflow,
      apkWorkflow: cfg.apkWorkflow
    }
  });
});

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('*', (req, res) => {
  const candidate = path.join(__dirname, req.path);
  if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return res.sendFile(candidate);
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => console.log(`ApexBuild running on port ${PORT}`));
