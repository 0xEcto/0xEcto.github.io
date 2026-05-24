---
layout: codex
title: Malware Development Codex
---

<div class="codex-wrapper">

  <div class="codex-page-header">
    <h1 class="codex-page-title">Malware Development Codex</h1>
    <p class="codex-page-subtitle">My personal reference implementations and code snippets for several malware development techniques</p> 
  </div>

  <div class="codex-layout">

    <aside class="codex-toc-sidebar" id="codex-toc">
      <p class="toc-label">Techniques</p>
      <ul class="toc-list" id="codex-toc-list">
        <li class="codex-toc-placeholder">Loading...</li>
      </ul>
    </aside>

    <div class="codex-main">

      <div id="codex-index">
        <p id="codex-status" class="codex-loading-msg"></p>
        <div id="codex-grid"></div>
      </div>

      <div id="codex-detail" style="display:none;">
        <button class="codex-back-btn" id="back-btn">&#8592; Back to Codex</button>
        <div id="codex-content"></div>
      </div>

    </div>
  </div>
</div>

<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/styles/atom-one-dark.min.css">
<script src="https://cdnjs.cloudflare.com/ajax/libs/highlight.js/11.9.0/highlight.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/marked@9/marked.min.js"></script>
<script src="{{ '/assets/js/codex.js' | relative_url }}"></script>
