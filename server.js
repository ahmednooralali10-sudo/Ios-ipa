const express = require('express');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '15mb' }));

const JOBS_STORE_PATH = path.join(__dirname, 'jobs-owner.json');

function loadJobsStore() {
  try {
    if (fs.existsSync(JOBS_STORE_PATH)) {
      return JSON.parse(fs.readFileSync(JOBS_STORE_PATH, 'utf8'));
    }
  } catch {}
  return { byClient: {}, byRun: {} };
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
    workflow: process.env.GITHUB_WORKFLOW || 'build-ipa.yml',
    branch: process.env.GITHUB_BRANCH || 'main'
  };
}

function normalizeUrl(raw) {
  let u = String(raw || '').trim();
  if (u.startsWith('/https://') || u.startsWith('/http://')) {
    u = u.slice(1);
  }
  if (u && !/^https?:\/\//i.test(u)) {
    u = 'https://' + u;
  }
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

function extractIpaFromZipBuffer(zipBuffer) {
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

    if (/\.ipa$/i.test(fileName) && !fileName.endsWith('/')) {
      if (localHeaderOffset + 30 > zipBuffer.length || zipBuffer.readUInt32LE(localHeaderOffset) !== LOC_SIG) {
        return null;
      }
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

app.get('/api/health', (req, res) => {
  const cfg = getGithubConfig();
  res.json({
    ok: true,
    githubConfigured: Boolean(cfg.token && cfg.owner && cfg.repo),
    repo: cfg.owner && cfg.repo ? `${cfg.owner}/${cfg.repo}` : null,
    workflow: cfg.workflow,
    branch: cfg.branch
  });
});

app.post('/api/build-ipa', async (req, res) => {
  try {
    const cfg = getGithubConfig();
    if (!cfg.token || !cfg.owner || !cfg.repo) {
      return res.status(400).json({
        error: 'لم يتم إعداد متغيرات البيئة (GITHUB_TOKEN, GITHUB_OWNER, GITHUB_REPO) على Render بعد.'
      });
    }

    const sourceUrl = normalizeUrl(req.body.url);
    const appName = String(req.body.appName || 'WebApp').replace(/[\\/:*?"<>|]/g, '').trim() || 'WebApp';
    const bundleId = String(req.body.bundleId || 'com.mahdi.webapp').replace(/[^a-zA-Z0-9.-]/g, '').trim() || 'com.mahdi.webapp';
    const platform = String(req.body.platform || 'ios');
    const iconBase64 = String(req.body.iconBase64 || '').slice(0, 120000);
    const clientId = String(req.body.clientId || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);

    if (!sourceUrl) {
      return res.status(400).json({ error: 'يرجى إدخال رابط موقع صالح.' });
    }

    if (platform !== 'ios') {
      return res.json({
        mode: 'android-config',
        message: 'تم تجهيز إعدادات أندرويد. بناء APK حقيقي يحتاج سيرفر Gradle/Android SDK.',
        config: { platform: 'android', appName, packageName: bundleId, sourceUrl }
      });
    }

    const apiUrl = `https://api.github.com/repos/${cfg.owner}/${cfg.repo}/actions/workflows/${cfg.workflow}/dispatches`;
    const ghRes = await fetch(apiUrl, {
      method: 'POST',
      headers: ghHeaders(cfg.token),
      body: JSON.stringify({
        ref: cfg.branch,
        inputs: {
          app_name: appName,
          bundle_id: bundleId,
          target_url: sourceUrl,
          icon_base64: iconBase64
        }
      })
    });

    if (!ghRes.ok) {
      const errText = await ghRes.text();
      return res.status(ghRes.status).json({
        error: `فشل تشغيل بناء GitHub Actions: ${ghRes.status}`,
        details: errText
      });
    }

    const store = loadJobsStore();
    if (clientId) {
      store.byClient[clientId] = store.byClient[clientId] || [];
      store.byClient[clientId].unshift({
        appName,
        bundleId,
        sourceUrl,
        requestedAt: Date.now(),
        runId: null
      });
      store.byClient[clientId] = store.byClient[clientId].slice(0, 30);
      saveJobsStore(store);
    }

    res.json({
      ok: true,
      message: 'تم إرسال طلب البناء إلى السيرفر. يمكنك متابعة الحالة وتحميل IPA من نفس الموقع.',
      payload: { appName, bundleId, sourceUrl, hasIcon: Boolean(iconBase64) }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/runs', async (req, res) => {
  try {
    const cfg = getGithubConfig();
    const clientId = String(req.query.clientId || '').replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
    if (!cfg.token || !cfg.owner || !cfg.repo) {
      return res.status(400).json({ error: 'متغيرات GitHub غير مكتملة.' });
    }

    const url = `https://api.github.com/repos/${cfg.owner}/${cfg.repo}/actions/workflows/${cfg.workflow}/runs?per_page=20`;
    const ghRes = await fetch(url, { headers: ghHeaders(cfg.token) });
    const data = await ghRes.json();
    if (!ghRes.ok) {
      return res.status(ghRes.status).json({ error: 'فشل جلب سجل التشغيل', details: data });
    }

    const store = loadJobsStore();
    const ghRuns = data.workflow_runs || [];

    const allClientEntries = [];
    for (const [cid, list] of Object.entries(store.byClient || {})) {
      for (const item of list) allClientEntries.push({ cid, item });
    }

    for (const r of ghRuns) {
      if (store.byRun[r.id]) continue;
      const runTime = new Date(r.created_at).getTime();
      const match = allClientEntries
        .filter(e => !e.item.runId && Math.abs(runTime - e.item.requestedAt) < 120000)
        .sort((a, b) => Math.abs(runTime - a.item.requestedAt) - Math.abs(runTime - b.item.requestedAt))[0];
      if (match) {
        match.item.runId = r.id;
        store.byRun[r.id] = { clientId: match.cid, appName: match.item.appName };
      }
    }
    saveJobsStore(store);

    const runs = ghRuns
      .filter(r => {
        const meta = store.byRun[r.id];
        return clientId && meta && meta.clientId === clientId;
      })
      .map(r => {
        const meta = store.byRun[r.id] || {};
        return {
          id: r.id,
          appName: meta.appName || r.name,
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

app.get('/api/download-ipa/:runId', async (req, res) => {
  try {
    const cfg = getGithubConfig();
    const runId = String(req.params.runId || '').replace(/[^0-9]/g, '');
    if (!runId) return res.status(400).json({ error: 'رقم التشغيل غير صالح.' });

    const artRes = await fetch(
      `https://api.github.com/repos/${cfg.owner}/${cfg.repo}/actions/runs/${runId}/artifacts`,
      { headers: ghHeaders(cfg.token) }
    );
    const artData = await artRes.json();
    const artifact = (artData.artifacts || []).find(a => !a.expired);

    if (!artifact) {
      return res.status(404).json({ error: 'لا يوجد ملف IPA جاهز بعد لهذا التشغيل.' });
    }

    const zipRes = await fetch(artifact.archive_download_url, {
      headers: {
        Authorization: `Bearer ${cfg.token}`,
        Accept: 'application/vnd.github+json'
      }
    });

    if (!zipRes.ok) {
      return res.status(zipRes.status).json({ error: 'فشل تنزيل ملف البناء من المصدر.' });
    }

    const zipBuf = Buffer.from(await zipRes.arrayBuffer());
    const extracted = extractIpaFromZipBuffer(zipBuf);

    if (extracted) {
      const safeName = extracted.name.replace(/[^a-zA-Z0-9._-]/g, '_') || 'App.ipa';
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename="${safeName}"`);
      return res.send(extracted.buffer);
    }

    const safeZip = `${artifact.name || 'build'}.zip`.replace(/[^a-zA-Z0-9._-]/g, '_');
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename="${safeZip}"`);
    res.send(zipBuf);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('*', (req, res) => {
  const candidate = path.join(__dirname, req.path);
  if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
    return res.sendFile(candidate);
  }
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`IPA Studio running on port ${PORT}`);
});
