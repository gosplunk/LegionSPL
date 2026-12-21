/* Ask Model has its own server-owned conversation. Search history stays in the page. */
(() => {
  'use strict';
  const byId = id => document.getElementById(id);

  async function request(path, body, signal) {
    const options = {credentials:'same-origin', cache:'no-store', signal};
    if (body !== undefined) {
      options.method = 'POST';
      options.headers = {'Content-Type':'application/json'};
      options.body = JSON.stringify(body);
    }
    const response = await fetch('/api/ask-model/' + path, options);
    const data = await response.json().catch(() => ({}));
    if (!response.ok || data.error) {
      const reason = data.message || data.error?.message || data.error;
      const model = data.model && !String(reason).includes(data.model) ? data.model + ' — ' : '';
      throw new Error(model + (reason || 'Request failed (' + response.status + ').'));
    }
    return data;
  }

  function cell(parent, tag, value) {
    const el = document.createElement(tag);
    el.textContent = value == null ? '—' : typeof value === 'object' ? JSON.stringify(value) : String(value);
    parent.append(el);
    return el;
  }

  function preview(target, result) {
    target.replaceChildren();
    const group = document.createElement('div');
    group.className = 'mcp-preview-scroll';
    group.tabIndex = 0;
    group.setAttribute('role','region');
    group.setAttribute('aria-label','Fields and rows shared with the model');
    const table = document.createElement('table');
    const fields = result.fields;
    cell(table,'caption',result.rows.length + (result.rows.length === 1 ? ' row' : ' rows') + ' shared');
    const heading = table.createTHead().insertRow();
    cell(heading,'th','Row').scope = 'col';
    for (const field of fields) cell(heading,'th',field).scope = 'col';
    const body = table.createTBody();
    result.rows.forEach((row, index) => {
      const tr = body.insertRow();
      cell(tr,'th',index + 1).scope = 'row';
      for (const field of fields) cell(tr,'td',row[field]);
    });
    group.append(table);
    target.append(group);
    if (result.limit_note) cell(target,'p',result.limit_note).className = 'mcp-attachment-limit';
  }

  function mount({onModeChange, onSearchDraft, revision}) {
    const composer = document.querySelector('.mcp-composer-bottom');
    const headerCopy = document.querySelector('.mcp-header-copy p');
    const searchDescription = headerCopy.textContent;
    const emptyDescription = byId('mcp-empty').querySelector('p');
    const input = byId('mcp-question');
    const send = byId('mcp-send');
    const modes = Array.from(composer.querySelectorAll('[data-chat-mode]'));
    const attachmentActions = byId('mcp-attachment-actions');
    const pick = byId('mcp-pick-result');
    const remove = byId('mcp-remove-attachment');
    const dialog = byId('mcp-attach-dialog');
    const select = byId('mcp-result-select');
    const modelTurns = byId('mcp-model-turns');
    const notice = byId('mcp-model-notice');
    let mode = 'search';
    let pending = null;
    let sessionRequest = null;
    let eligible = [];
    let selected = null;
    let listGeneration = 0;

    function session() {
      if (!sessionRequest) {
        const opening = request('session', {}).then(data => {
          if (typeof data.chat_id !== 'string' || !data.chat_id) throw new Error('Could not open the conversation.');
          return data.chat_id;
        }).catch(error => {
          if (sessionRequest === opening) sessionRequest = null;
          throw error;
        });
        sessionRequest = opening;
      }
      return sessionRequest;
    }

    function lockModes(locked) {
      modes.forEach(button => { button.disabled = locked; });
    }

    function showNotice(message) {
      notice.textContent = message;
      notice.hidden = !message;
    }

    function renderSelection() {
      attachmentActions.hidden = mode !== 'ask' || !eligible.length;
      pick.disabled = Boolean(pending);
      pick.textContent = selected ? 'Attached · ' + selected.question : 'Attach search result';
      pick.setAttribute('aria-label', selected ? 'Preview attachment: ' + selected.question : 'Attach search result');
      remove.hidden = !selected;
      remove.disabled = Boolean(pending);
    }

    function validPreview(item) {
      return item && typeof item.id === 'string' && typeof item.question === 'string' &&
        Array.isArray(item.rows) && Array.isArray(item.fields);
    }

    async function refreshResults() {
      const token = ++listGeneration;
      showNotice('');
      try {
        const id = await session();
        if (token !== listGeneration) return;
        const data = await request('results?chat_id=' + encodeURIComponent(id));
        if (token !== listGeneration) return;
        eligible = Array.isArray(data.results) ? data.results.filter(validPreview) : [];
        selected = eligible.find(item => item.id === selected?.id) || null;
        renderSelection();
      } catch (error) {
        if (token !== listGeneration) return;
        eligible = [];
        selected = null;
        renderSelection();
        showNotice('Search results unavailable. ' + error.message);
      }
    }

    function hideTips() {
      for (const button of modes) byId(button.getAttribute('aria-describedby')).hidden = true;
    }

    function changeMode(next) {
      mode = next;
      const asking = next === 'ask';
      composer.dataset.chatMode = next;
      headerCopy.textContent = asking ? 'Only search results you attach are shared with the local model.' : searchDescription;
      emptyDescription.hidden = asking;
      for (const button of modes) button.setAttribute('aria-pressed', String(button.dataset.chatMode === next));
      onModeChange(asking);
      if (asking) send.textContent = pending ? 'Asking…' : 'Ask Model';
      else {
        listGeneration++;
        selected = null;
        showNotice('');
      }
      renderSelection();
    }

    for (const button of modes) {
      const tip = byId(button.getAttribute('aria-describedby'));
      const showTip = () => { hideTips(); tip.hidden = false; };
      button.addEventListener('pointerenter', showTip);
      button.addEventListener('pointerleave', event => {
        if (event.pointerType !== 'touch') tip.hidden = true;
      });
      button.addEventListener('focus', showTip);
      button.addEventListener('blur', () => { tip.hidden = true; });
      button.addEventListener('click', () => {
        if (mode !== button.dataset.chatMode) {
          changeMode(button.dataset.chatMode);
          if (mode === 'ask') refreshResults();
        }
        showTip();
      });
    }
    document.addEventListener('pointerdown', event => {
      if (!event.target.closest('.mcp-mode-switch')) hideTips();
    });
    document.addEventListener('keydown', event => { if (event.key === 'Escape') hideTips(); });

    const currentOption = () => eligible.find(item => item.id === select.value);
    function previewOption() {
      const item = currentOption();
      if (item) preview(byId('mcp-attachment-preview'),item);
    }
    pick.onclick = () => {
      if (!eligible.length || pending) return;
      select.replaceChildren(...eligible.map(item => new Option(item.question,item.id)));
      if (selected) select.value = selected.id;
      previewOption();
      dialog.showModal();
      select.focus();
    };
    select.onchange = previewOption;
    byId('mcp-cancel-attachment').onclick = () => dialog.close();
    byId('mcp-confirm-attachment').onclick = () => {
      selected = currentOption() || null;
      dialog.close();
      renderSelection();
      input.focus();
    };
    remove.onclick = () => {
      selected = null;
      renderSelection();
      pick.focus();
    };

    function attachmentDetails(result) {
      const details = document.createElement('details');
      details.className = 'mcp-sent-attachment';
      cell(details,'summary','Attached search result · ' + result.question);
      const content = document.createElement('div');
      preview(content,result);
      details.append(content);
      return details;
    }

    async function submit(message) {
      if (!message || pending || mode !== 'ask') return;
      const run = new AbortController();
      pending = run;
      const submittedRevision = revision();
      const attached = selected;
      lockModes(true);
      send.disabled = true;
      send.textContent = 'Asking…';
      renderSelection();
      showNotice('');
      byId('mcp-empty').hidden = true;
      const turn = document.createElement('article');
      turn.className = 'mcp-response mcp-model-response';
      turn.setAttribute('aria-label','Ask Model response');
      const header = document.createElement('header');
      header.className = 'mcp-question-header';
      cell(header,'p',message).className = 'mcp-user-bubble-text';
      turn.append(header);
      if (attached) turn.append(attachmentDetails(attached));
      const author = cell(turn,'h2','Ask Model');
      const answer = cell(turn,'div','Waiting for the local model…');
      answer.className = 'mcp-summary-copy mcp-markdown';
      answer.setAttribute('role','status');
      modelTurns.append(turn);
      const thread = byId('mcp-thread');
      thread.scrollTop = thread.scrollHeight;
      try {
        const chatId = await session();
        if (pending !== run) return;
        const data = await request('chat', {
          chat_id:chatId, message, ...(attached ? {attachment_id:attached.id} : {}),
        }, run.signal);
        if (pending !== run) return;
        if (typeof data.answer !== 'string' || !data.answer.trim() || !data.model) throw new Error('The model returned an incomplete response.');
        turn.dataset.requestId = data.request_id || '';
        author.textContent = 'Ask Model · ' + data.model;
        window.LegionMcpResponse.renderMarkdown(answer,data.answer);
        turn.querySelector('.mcp-sent-attachment')?.remove();
        if (validPreview(data.attachment)) header.after(attachmentDetails(data.attachment));
        const edit = cell(turn,'button','Review in Search Splunk');
        edit.type = 'button';
        edit.className = 'mcp-tool-btn mcp-search-draft';
        if (data.suggest_search) edit.classList.add('is-suggested');
        edit.onclick = () => {
          if (send.disabled) return;
          changeMode('search');
          onSearchDraft(message);
        };
        selected = null;
        if (revision() === submittedRevision && input.value.trim() === message) input.value = '';
      } catch (error) {
        if (pending !== run) return;
        author.textContent = 'Ask Model';
        answer.textContent = error.message;
        turn.dataset.outcome = 'error';
      } finally {
        if (pending === run) {
          pending = null;
          send.disabled = false;
          send.textContent = 'Ask Model';
          lockModes(false);
          renderSelection();
          thread.scrollTop = thread.scrollHeight;
        }
      }
    }

    window.addEventListener('legion:mcp-chat-cleared', () => {
      if (sessionRequest) sessionRequest.then(chat_id => request('clear',{chat_id})).catch(() => {});
      sessionRequest = null;
      pending?.abort();
      pending = null;
      selected = null;
      eligible = [];
      if (dialog.open) dialog.close();
      modelTurns.replaceChildren();
      hideTips();
      changeMode('search');
      lockModes(false);
      send.disabled = false;
    });
    return {session, lockModes, submit, isActive:() => mode === 'ask'};
  }

  window.LegionAskModel = {mount};
})();
