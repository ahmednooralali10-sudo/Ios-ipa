const express = require('express');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '10mb' }));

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

app.get('/api/health', (req, res) => {
  const cfg = getGithubConfig();
  res.json({
    ok: true,
    githubConfigured: Boolean(cfg.token && cfg.owner && cfg.repo),
    repo: cfg.owner && cfg.repo ? `${cfg.owner}/${cfg.repo}` : null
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
      headers: {
        'Authorization': `Bearer ${cfg.token}`,
        'Accept': 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        ref: cfg.branch,
        inputs: {
          app_name: appName,
          bundle_id: bundleId,
          target_url: sourceUrl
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

    res.json({
      ok: true,
      message: 'تم إرسال طلب بناء IPA حقيقي إلى GitHub Actions (macOS). يمكنك متابعة الحالة وتحميل الملف من رابط التشغيل.',
      actionsUrl: `https://github.com/${cfg.owner}/${cfg.repo}/actions/workflows/${cfg.workflow}`,
      payload: { appName, bundleId, sourceUrl }
    });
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
  console.log(`IPA Studio (single-folder) running on port ${PORT}`);
});
