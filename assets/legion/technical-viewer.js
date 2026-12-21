/* Local presentation only: inspect/copy existing DOM payloads, never fetch work. */
(function () {
  'use strict';
  const sourceSelector = '[data-legion-technical], .mcp-markdown pre, .mcp-row-inspector pre';
  let dialog, payload, title, status, wrapButton, invoker, observer, scrollBefore, generation = 0;
  function sourceText(source) {
    if (source.tagName === 'OL') return [...source.children].map(li => li.textContent).join('\n');
    const clone = source.cloneNode(true);
    clone.querySelectorAll('[aria-hidden="true"]').forEach(el => el.remove());
    return clone.textContent || '';
  }
  function sourceTitle(source) {
    const id = source.id || source.dataset.mcpId;
    if (id === 'mcp-spl') return source.closest('.mcp-response')?.querySelector('[id="mcp-spl-disposition"],[data-mcp-id="mcp-spl-disposition"]')?.textContent || 'SPL';
    return source.dataset.technicalTitle || (source.closest('.mcp-row-inspector') ? 'Result row data' : 'Code block');
  }
  function button(label, action) {
    const b = document.createElement('button'); b.type = 'button'; b.className = 'legion-viewer-button';
    b.textContent = label; b.dataset.technicalAction = action; return b;
  }
  async function copyContent(text, host, current, scroller = host) {
    if (navigator.clipboard?.writeText) {
      try { await navigator.clipboard.writeText(text); return; } catch (_) {}
    }
    if (!current()) return;
    // The established LAN URL uses HTTP; keep copy usable without Clipboard API.
    const selection = window.getSelection(), ranges = [];
    for (let i = 0; selection && i < selection.rangeCount; i++) ranges.push(selection.getRangeAt(i).cloneRange());
    const focused = document.activeElement, top = scroller.scrollTop, left = scroller.scrollLeft;
    const field = document.createElement('textarea'); field.value = text; field.tabIndex = -1;
    field.setAttribute('aria-hidden','true'); field.style.cssText = 'position:fixed;left:0;top:0;width:1px;height:1px;opacity:0;pointer-events:none;';
    host.append(field); let copied = false;
    try { field.focus({preventScroll:true}); field.select(); copied = !!document.execCommand?.('copy'); }
    finally {
      field.remove(); focused?.focus({preventScroll:true});
      if (selection) { selection.removeAllRanges(); for (const range of ranges) selection.addRange(range); }
      scroller.scrollTop = top; scroller.scrollLeft = left;
    }
    if (!copied) throw new Error('Copy unavailable');
  }
  function decorate(root) {
    const sources = [...root.querySelectorAll(sourceSelector)];
    if (root.matches?.(sourceSelector)) sources.unshift(root);
    for (const source of sources) {
      if (source.closest('.legion-technical-region')) continue;
      const region = document.createElement('div'); region.className = 'legion-technical-region';
      const toolbar = document.createElement('div'); toolbar.className = 'legion-technical-toolbar';
      const label = document.createElement('span'); label.className = 'legion-technical-caption'; label.textContent = 'Inline view';
      const isCode = source.id === 'mcp-spl' || source.dataset.mcpId === 'mcp-spl' || source.closest('.mcp-markdown');
      const full = button(isCode ? 'Expand code' : 'Expand details', 'open'); full.setAttribute('aria-haspopup','dialog'); full.setAttribute('aria-controls','legion-technical-dialog');
      toolbar.append(label,full); source.before(region); region.append(toolbar,source);
      source.classList.add('legion-technical-source'); source.tabIndex = 0;
      if (source.tagName !== 'OL') source.setAttribute('role','region');
      source.setAttribute('aria-label',source.dataset.technicalTitle || sourceTitle(source));
      // Each payload owns overflow. Its disclosure and shell do not scroll.
      region.dataset.technicalKind = source.id || source.dataset.mcpId || 'code';
    }
  }
  function ensureDialog() {
    if (dialog) return;
    dialog = document.createElement('dialog'); dialog.id = 'legion-technical-dialog'; dialog.className = 'legion-technical-dialog';
    dialog.setAttribute('aria-labelledby','legion-technical-title');
    const head = document.createElement('header'); head.className = 'legion-technical-dialog-header';
    const heading = document.createElement('div');
    const eyebrow = document.createElement('span'); eyebrow.className = 'legion-viewer-eyebrow'; eyebrow.textContent = 'Technical viewer';
    title = document.createElement('h2'); title.id = 'legion-technical-title'; heading.append(eyebrow,title);
    const actions = document.createElement('div'); actions.className = 'legion-viewer-actions';
    wrapButton = button('Wrap lines', 'wrap'); wrapButton.setAttribute('aria-pressed','true');
    const copy = button('Copy content','copy'), close = button('Close','close'); close.id = 'legion-technical-close'; close.autofocus = true;
    actions.append(wrapButton,copy,close); head.append(heading,actions);
    status = document.createElement('div'); status.className = 'legion-technical-viewer-status'; status.setAttribute('role','status'); status.setAttribute('aria-live','polite');
    payload = document.createElement('pre'); payload.id = 'legion-technical-content'; payload.tabIndex = 0; payload.dataset.wrap = 'true'; payload.setAttribute('aria-label','Full technical content');
    dialog.append(head,status,payload); document.body.append(dialog);
    dialog.addEventListener('click', async event => {
      const action = event.target.closest('[data-technical-action]')?.dataset.technicalAction;
      if (action === 'close') dialog.close();
      else if (action === 'wrap') { const enabled = payload.dataset.wrap !== 'true'; payload.dataset.wrap = String(enabled); wrapButton.setAttribute('aria-pressed',String(enabled)); }
      else if (action === 'copy') {
        const view = generation;
        try { await copyContent(payload.textContent, dialog, () => dialog.open && generation === view, payload); if (dialog.open && generation === view) status.textContent = 'Content copied.'; }
        catch (_) { if (dialog.open && generation === view) status.textContent = 'Copy unavailable. Select the content to copy it.'; }
      }
    });
    // Closing a viewer while an investigation runs must not invoke cancellation.
    dialog.addEventListener('keydown', event => { if (event.key === 'Escape') event.stopPropagation(); });
    dialog.addEventListener('close', () => {
      generation++;
      document.body.classList.remove('legion-technical-viewer-open'); payload.textContent = '';
      if (invoker?.isConnected && invoker.getClientRects().length) invoker.focus({preventScroll:true});
      else document.getElementById('mcp-question')?.focus({preventScroll:true});
      if (scrollBefore?.thread.isConnected) scrollBefore.thread.scrollTop = scrollBefore.top;
      invoker = null; scrollBefore = null;
    });
  }
  function open(source, control) {
    if (!source || !source.isConnected) return;
    ensureDialog(); if (dialog.open) return;
    generation++;
    invoker = control; const thread = document.getElementById('mcp-thread');
    scrollBefore = thread ? {thread,top:thread.scrollTop} : null;
    title.textContent = sourceTitle(source); payload.textContent = sourceText(source); status.textContent = 'Complete content available in this view.';
    payload.dataset.wrap = 'true'; wrapButton.setAttribute('aria-pressed','true');
    document.body.classList.add('legion-technical-viewer-open'); dialog.showModal(); payload.scrollTop = 0; payload.scrollLeft = 0;
  }
  function click(event) {
    const control = event.target.closest('[data-technical-action="open"]'); if (!control) return;
    const source = control.closest('.legion-technical-region')?.querySelector(sourceSelector);
    if (source) open(source,control);
  }
  function mount() {
    const root = document.querySelector('.mcp-page'); if (!root || observer) return;
    ensureDialog(); decorate(root); root.addEventListener('click',click);
    observer = new MutationObserver(changes => {
      for (const change of changes) for (const node of change.addedNodes) if (node.nodeType === 1) decorate(node);
    });
    observer.observe(root,{childList:true,subtree:true});
  }
  window.addEventListener('pagehide', () => {
    observer?.disconnect(); observer = null;
    document.querySelector('.mcp-page')?.removeEventListener('click',click);
    if (dialog?.open) dialog.close();
  });
  window.addEventListener('pageshow', mount);
  window.LegionTechnicalViewer = {mount,sourceText,copyContent};
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded',mount,{once:true}); else mount();
})();
