(function () {
  const REPO     = '0xEcto/Malware-Development-Codex';
  const BRANCH   = 'main';
  const RAW      = `https://raw.githubusercontent.com/${REPO}/${BRANCH}`;
  const API      = `https://api.github.com/repos/${REPO}/contents`;
  const REPO_URL = `https://github.com/${REPO}`;

  const CODE_EXTS = new Set([
    '.c', '.cpp', '.h', '.hpp', '.cc', '.cxx',
    '.asm', '.s', '.py', '.rs', '.go', '.ps1', '.cs', '.bas',
  ]);

  const EXT_LANG = {
    '.c': 'c',     '.h': 'c',
    '.cpp': 'cpp', '.hpp': 'cpp', '.cc': 'cpp', '.cxx': 'cpp',
    '.asm': 'x86asm', '.s': 'x86asm',
    '.py': 'python',
    '.rs': 'rust',
    '.go': 'go',
    '.ps1': 'powershell',
    '.cs': 'csharp',
  };

  function getExt(name) {
    const i = name.lastIndexOf('.');
    return i >= 0 ? name.slice(i).toLowerCase() : '';
  }

  function isCodeFile(name) {
    if (/\.(vcxproj|slnx?|filters|user|suo|db|opendb|ilk|pdb|obj|exe|dll|lib|exp|cache)$/i.test(name)) return false;
    if (name.startsWith('.')) return false;
    return CODE_EXTS.has(getExt(name));
  }

  function getLang(name) {
    return EXT_LANG[getExt(name)] || 'plaintext';
  }

  function folderSlug(name) {
    return name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
  }

  function folderTitle(name) {
    return name.replace(/^\d+[-_]/, '').replace(/[-_]/g, ' ');
  }

  async function apiFetch(path) {
    const res = await fetch(`${API}${path}`);
    if (!res.ok) {
      if (res.status === 403) throw new Error('GitHub API rate limit reached — try again in an hour.');
      if (res.status === 404) throw new Error('Not found.');
      throw new Error(`API error ${res.status}`);
    }
    return res.json();
  }

  async function rawFetch(path) {
    const res = await fetch(`${RAW}${path}`);
    if (!res.ok) throw new Error(`Could not fetch ${path}`);
    return res.text();
  }

  function parseReadme(text) {
    const fmMatch = text.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
    const frontmatter = {};
    let body = text;
    if (fmMatch) {
      body = fmMatch[2];
      const fm     = fmMatch[1];
      const titleM = fm.match(/^title:\s*(.+)$/m);
      const tagsM  = fm.match(/^tags:\s*\[([^\]]+)\]$/m);
      if (titleM) frontmatter.title = titleM[1].trim().replace(/^["']|["']$/g, '');
      if (tagsM)  frontmatter.tags  = tagsM[1].split(',').map(t => t.trim());
    }
    return { frontmatter, body };
  }

  function firstParagraph(body) {
    for (const line of body.split('\n')) {
      const t = line.trim();
      if (t && !t.startsWith('#') && !t.startsWith('```') && !t.startsWith('!') && !t.startsWith('<')) {
        return t.length > 160 ? t.slice(0, 160) + '…' : t;
      }
    }
    return null;
  }

  function tagsHtml(tags) {
    return (tags || []).map(t => `<span class="codex-tag">${t}</span>`).join('');
  }

  // ── Fetch ────────────────────────────────────────────────────────

  let _folders = [];

  async function fetchFolders() {
    const items = await apiFetch('/');
    return items.filter(i => i.type === 'dir' && !i.name.startsWith('.'));
  }

  // ── TOC ──────────────────────────────────────────────────────────

  function populateToc(folders) {
    const list = document.getElementById('codex-toc-list');
    list.innerHTML = '';
    for (const folder of folders) {
      const li = document.createElement('li');
      const a  = document.createElement('a');
      a.href           = `#${folderSlug(folder.name)}`;
      a.className      = 'toc-link';
      a.dataset.folder = folder.name;
      a.textContent    = folderTitle(folder.name);
      a.addEventListener('click', e => { e.preventDefault(); showDetail(folder.name); });
      li.appendChild(a);
      list.appendChild(li);
    }
  }

  function setActiveToc(folderName) {
    document.querySelectorAll('#codex-toc-list .toc-link').forEach(a => {
      a.classList.toggle('active', a.dataset.folder === folderName);
    });
  }

  function clearActiveToc() {
    document.querySelectorAll('#codex-toc-list .toc-link').forEach(a => a.classList.remove('active'));
  }

  // ── Index ────────────────────────────────────────────────────────

  function renderIndex(folders) {
    const grid   = document.getElementById('codex-grid');
    const status = document.getElementById('codex-status');
    status.style.display = 'none';
    grid.innerHTML = '';

    if (!folders.length) {
      status.textContent   = 'No techniques found.';
      status.style.display = 'block';
      return;
    }

    for (const folder of folders) {
      const card = document.createElement('a');
      card.href        = `#${folderSlug(folder.name)}`;
      card.className   = 'codex-card';
      card.dataset.folder = folder.name;
      card.innerHTML   = `
        <div class="codex-card-title">${folderTitle(folder.name)}</div>
        <div class="codex-card-loading">Loading...</div>`;
      card.addEventListener('click', e => { e.preventDefault(); showDetail(folder.name); });
      grid.appendChild(card);
      enrichCard(card, folder.name);
    }
  }

  async function enrichCard(card, folderName) {
    try {
      const contents   = await apiFetch(`/${encodeURIComponent(folderName)}`);
      const readmeFile = contents.find(f => f.name.toLowerCase() === 'readme.md');
      const codeFiles  = contents.filter(f => f.type === 'file' && isCodeFile(f.name));

      let title = folderTitle(folderName);
      let tags  = [];
      let desc  = null;

      if (readmeFile) {
        const text = await rawFetch(`/${folderName}/README.md`);
        const { frontmatter, body } = parseReadme(text);
        if (frontmatter.title) title = frontmatter.title;
        if (frontmatter.tags)  tags  = frontmatter.tags;
        desc = firstParagraph(body);
      }

      let inner = `<div class="codex-card-title">${title}</div>`;
      if (tags.length)      inner += `<div class="codex-card-tags">${tagsHtml(tags)}</div>`;
      if (desc)             inner += `<p class="codex-card-desc">${desc}</p>`;
      if (codeFiles.length) inner += `<div class="codex-card-files">${codeFiles.map(f => f.name).join('  ·  ')}</div>`;

      card.innerHTML = inner;
    } catch (_) {
      const loading = card.querySelector('.codex-card-loading');
      if (loading) loading.remove();
    }
  }

  // ── Detail ───────────────────────────────────────────────────────

  function scrollToEl(id) {
    const el = document.getElementById(id);
    if (!el) return;
    const top = el.getBoundingClientRect().top + window.scrollY - 80;
    window.scrollTo({ top, behavior: 'smooth' });
  }

  function populateFileToc(hasReadme, codeFiles) {
    const toc   = document.getElementById('codex-toc');
    const label = toc.querySelector('.toc-label');
    const list  = document.getElementById('codex-toc-list');

    label.textContent = 'Contents';
    toc.style.display = '';
    list.innerHTML    = '';

    if (hasReadme) {
      const li = document.createElement('li');
      const a  = document.createElement('a');
      a.href      = '#codex-detail-header';
      a.className = 'toc-link';
      a.textContent = 'Overview';
      a.addEventListener('click', e => { e.preventDefault(); scrollToEl('codex-detail-header'); });
      li.appendChild(a);
      list.appendChild(li);
    }

    for (const file of codeFiles) {
      const fileId = `file-${folderSlug(file.name)}`;
      const li = document.createElement('li');
      const a  = document.createElement('a');
      a.href      = `#${fileId}`;
      a.className = 'toc-link codex-file-toc-link';
      a.textContent = file.name;
      a.addEventListener('click', e => { e.preventDefault(); scrollToEl(fileId); });
      li.appendChild(a);
      list.appendChild(li);
    }
  }

  async function showDetail(folderName) {
    document.getElementById('codex-index').style.display = 'none';
    document.getElementById('codex-toc').style.display   = 'none';
    const detail  = document.getElementById('codex-detail');
    detail.style.display = 'block';
    const wrapper = document.querySelector('.codex-wrapper');
    if (wrapper) wrapper.classList.add('in-detail');
    const content = document.getElementById('codex-content');
    content.innerHTML = '<p class="codex-loading-msg">Loading...</p>';

    window.location.hash = folderSlug(folderName);
    window.scrollTo(0, 0);

    try {
      const contents   = await apiFetch(`/${encodeURIComponent(folderName)}`);
      const readmeFile = contents.find(f => f.name.toLowerCase() === 'readme.md');
      const codeFiles  = contents.filter(f => f.type === 'file' && isCodeFile(f.name));

      let title      = folderTitle(folderName);
      let tags       = [];
      let readmeHtml = '';

      if (readmeFile) {
        const text = await rawFetch(`/${folderName}/README.md`);
        const { frontmatter, body } = parseReadme(text);
        if (frontmatter.title) title = frontmatter.title;
        if (frontmatter.tags)  tags  = frontmatter.tags;
        readmeHtml = marked.parse(body);
      }

      let html = `
        <div class="codex-detail-header" id="codex-detail-header">
          <h1 class="codex-detail-title">${title}</h1>
          ${tags.length ? `<div class="codex-detail-tags">${tagsHtml(tags)}</div>` : ''}
          <a class="codex-source-link"
             href="${REPO_URL}/tree/${BRANCH}/${encodeURIComponent(folderName)}"
             target="_blank" rel="noopener">View full source on GitHub &#8599;</a>
        </div>`;

      if (readmeHtml) {
        html += `<div class="codex-readme">${readmeHtml}</div>`;
      }

      for (const file of codeFiles) {
        const fileId  = `file-${folderSlug(file.name)}`;
        const code    = await rawFetch(`/${folderName}/${file.name}`);
        const lang    = getLang(file.name);
        const escaped = code.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
        html += `
          <div class="codex-file-block" id="${fileId}">
            <div class="codex-file-tab">
              <span class="codex-file-name">${file.name}</span>
              <button class="copy-btn">Copy</button>
            </div>
            <pre><code class="language-${lang}">${escaped}</code></pre>
          </div>`;
      }

      content.innerHTML = html;
      content.querySelectorAll('pre code').forEach(el => hljs.highlightElement(el));

      content.querySelectorAll('.copy-btn').forEach(btn => {
        btn.addEventListener('click', () => {
          const code = btn.closest('.codex-file-block').querySelector('code');
          navigator.clipboard.writeText(code.textContent).then(() => {
            btn.textContent = 'Copied!';
            btn.classList.add('copied');
            setTimeout(() => { btn.textContent = 'Copy'; btn.classList.remove('copied'); }, 2000);
          });
        });
      });

      populateFileToc(!!readmeFile, codeFiles);

    } catch (e) {
      content.innerHTML = `<p style="color:#e06c6c;font-family:'Noto Sans JP',sans-serif;">Error: ${e.message}</p>`;
    }
  }

  function showIndex() {
    document.getElementById('codex-detail').style.display = 'none';
    document.getElementById('codex-index').style.display  = 'block';
    const wrapper = document.querySelector('.codex-wrapper');
    if (wrapper) wrapper.classList.remove('in-detail');
    const toc   = document.getElementById('codex-toc');
    const label = toc.querySelector('.toc-label');
    label.textContent = 'Techniques';
    populateToc(_folders);
    clearActiveToc();
    history.pushState('', document.title, window.location.pathname);
    window.scrollTo(0, 0);
  }

  // ── Init ─────────────────────────────────────────────────────────

  document.addEventListener('DOMContentLoaded', async () => {
    document.getElementById('back-btn').addEventListener('click', e => {
      e.preventDefault();
      showIndex();
    });

    const status = document.getElementById('codex-status');
    status.textContent   = 'Loading techniques...';
    status.style.display = 'block';

    try {
      _folders = await fetchFolders();
    } catch (e) {
      status.textContent = `Error: ${e.message}`;
      status.style.color = '#e06c6c';
      const placeholder  = document.querySelector('.codex-toc-placeholder');
      if (placeholder) placeholder.textContent = '—';
      return;
    }

    populateToc(_folders);

    const hash = window.location.hash.slice(1);
    if (hash) {
      const match = _folders.find(f => folderSlug(f.name) === hash);
      if (match) {
        showDetail(match.name);
        return;
      }
    }

    renderIndex(_folders);
  });
})();
