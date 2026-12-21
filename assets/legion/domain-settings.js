(() => {
  'use strict';
  const endpoint = '/api/environment/domain-settings';

  function fieldNoteEditor(form, savedNotes, observed, measure) {
    const region = document.createElement('section');
    region.className = 'envd-field-notes';
    const heading = document.createElement('h3');
    heading.textContent = 'Local field definitions';
    const help = document.createElement('p');
    help.textContent = 'Describe what a field means in this source. Investigations can retrieve these definitions when this mapping is enabled.';
    const rows = document.createElement('div');
    const add = document.createElement('button');
    add.type = 'button';
    add.textContent = 'Add field definition';
    add.className = 'envd-inspector-action';
    const choices = document.createElement('datalist');
    choices.id = 'envd-source-field-choices';
    for (const name of observed) choices.append(new Option(name, name));
    region.append(heading, help, choices, rows, add);
    form.append(region);

    function addRow(name, note) {
      const group = document.createElement('fieldset');
      const legend = document.createElement('legend');
      legend.textContent = 'Field definition';
      group.append(legend);
      function inputFor(labelText, key, value, multi) {
        const label = document.createElement('label');
        label.append(document.createTextNode(labelText));
        const input = document.createElement(multi ? 'textarea' : 'input');
        input.name = key;
        input.value = value;
        label.append(input);
        group.append(label);
        return input;
      }
      const field = inputFor('Field name (case-sensitive)', 'note_field', name, false);
      field.maxLength = 128;
      field.setAttribute('list', choices.id);
      field.required = true;
      const description = inputFor('Meaning in this source', 'note_description', note.description || '', true);
      description.maxLength = 512;
      inputFor('Aliases (one per line)', 'note_aliases', (note.aliases || []).join('\n'), true);
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'envd-inspector-action';
      remove.textContent = 'Remove definition';
      remove.addEventListener('click', () => { group.remove(); add.focus(); });
      group.append(remove);
      rows.append(group);
      return field;
    }

    Object.entries(savedNotes).forEach(([name, note]) => addRow(name, note));
    add.addEventListener('click', () => addRow('', {}).focus());
    if (measure) {
      const label = document.createElement('label');
      label.append(document.createTextNode('Field that means “' + measure + '” in this source'));
      const fieldChoice = document.createElement('input');
      fieldChoice.maxLength = 128;
      fieldChoice.setAttribute('list', choices.id);
      label.append(fieldChoice);
      const apply = document.createElement('button');
      apply.type = 'button';
      apply.className = 'envd-inspector-action';
      apply.textContent = 'Add this meaning';
      const feedback = document.createElement('p');
      feedback.setAttribute('role', 'status');
      apply.addEventListener('click', () => {
        const name = fieldChoice.value.trim();
        if (!name) { fieldChoice.focus(); return; }
        const row = Array.from(rows.children).find(group => group.querySelector('[name="note_field"]').value.trim() === name);
        if (row) {
          const aliases = row.querySelector('[name="note_aliases"]');
          const values = aliases.value.split('\n').map(value => value.trim()).filter(Boolean);
          if (!values.includes(measure)) aliases.value = [...values, measure].join('\n');
        } else {
          addRow(name, {aliases: [measure]});
        }
        feedback.textContent = 'Review the field definition below and save the mapping to use it.';
      });
      region.insertBefore(label, rows);
      region.insertBefore(apply, rows);
      region.insertBefore(feedback, rows);
    }
    return () => {
      const result = Object.create(null);
      for (const row of rows.children) {
        const field = row.querySelector('[name="note_field"]').value.trim();
        const description = row.querySelector('[name="note_description"]').value.trim();
        const aliases = row.querySelector('[name="note_aliases"]').value.split('\n').map(a => a.trim()).filter(Boolean);
        if (!field || (!description && !aliases.length)) throw new Error('Enter a field name and a meaning or alias for each definition.');
        if (Object.hasOwn(result, field)) throw new Error('Each field can have one definition in this source.');
        result[field] = {description, aliases: [...new Set(aliases)]};
      }
      return result;
    };
  }

  async function render(panel, index, sourcetype, observed = []) {
    const requested = new URLSearchParams(location.search);
    const rawMeasure = new URLSearchParams(location.hash.slice(1)).get('measure') || '';
    const measure = requested.get('index') === index && requested.get('sourcetype') === sourcetype &&
      requested.get('tab') === 'mapping' && rawMeasure.length <= 80 && /^[a-zA-Z0-9][a-zA-Z0-9 _-]*$/.test(rawMeasure)
      ? rawMeasure.trim() : '';
    panel.textContent = 'Loading investigation mapping…';
    try {
      const response = await fetch(endpoint, {credentials:'same-origin'});
      if (!response.ok) throw new Error('Could not read domain settings.');
      const {domains, can_edit} = await response.json();
      if (!panel.isConnected) return;
      const row = domains.find(item => item.index === index && item.sourcetype === sourcetype);
      const form = document.createElement('form');
      form.className = 'envd-mapping';
      const status = document.createElement('p');
      status.setAttribute('role','status');
      status.textContent = row ? 'Saved mapping for this source.' : 'No investigation mapping has been saved for this source.';
      form.append(status);
      if (measure && !can_edit) {
        status.textContent = 'Ask the owner of this source to define “' + measure +
          '” in Data Domains, then run your question again.';
      }
      function control(name, text, type, initial, choices) {
        const label = document.createElement('label');
        label.append(document.createTextNode(text));
        const input = document.createElement(choices ? 'select' : type === 'textarea' ? 'textarea' : 'input');
        if (choices) choices.forEach(value => input.add(new Option(value, value)));
        else if (input.tagName === 'INPUT') input.type = type;
        input.name = name;
        if (type === 'checkbox') input.checked = initial === true;
        else input.value = initial || '';
        input.disabled = !can_edit;
        label.append(input);
        form.append(label);
        return input;
      }
      const enabled = control('enabled','Use in investigations','checkbox',row ? row.enabled : Boolean(measure));
      const capability = control('capability','Investigation type','text',row?.capability || (measure ? 'application' : 'authentication'),
        ['authentication','network','process','application']);
      const fields = {};
      Object.entries({account:'Account field',destination:'Destination host field',realm:'Identity realm field',outcome:'Outcome field'})
        .forEach(([key,text]) => fields[key] = control(key,text,'text',row?.bindings?.[key]));
      const failure = control('failure','Failure value','text',row?.outcomes?.failure);
      const success = control('success','Success value','text',row?.outcomes?.success);
      const context = control('context','Source conditions (one field=value per line)','textarea',
        (row?.context || []).map(item => item.field + '=' + item.value).join('\n'));
      if (can_edit) {
        let savedAliases = row?.source_aliases || [];
        const aliases = control('source_aliases', 'Names analysts use for this source (one per line)', 'textarea', savedAliases.join('\n'));
        const aliasHelp = document.createElement('p');
        aliasHelp.textContent = 'Add up to 12 names for the whole source. Investigations use them when this mapping is enabled and source conditions and outcome values are empty.';
        form.append(aliasHelp);
        let savedNotes = row?.field_notes || {};
        const readNotes = fieldNoteEditor(form, savedNotes, observed, measure);
        if (measure) {
          if (row?.context?.length || Object.keys(row?.outcomes || {}).length) {
            status.textContent = 'This mapping covers a subset of events. An average across the whole source needs a definition that applies to every event.';
          } else {
            status.textContent = 'Choose the field for “' + measure + '” and save the mapping. Then return to Chat and run your question again.';
          }
        }
        const save = document.createElement('button');
        save.type = 'submit'; save.className = 'envd-search-link'; save.textContent = 'Save investigation mapping';
        form.append(save);
        form.addEventListener('submit', async event => {
          event.preventDefault(); save.disabled = true;
          try {
            const conditions = context.value.split('\n').filter(line => line.trim()).map(line => {
              const split = line.indexOf('=');
              if (split <= 0) throw new Error('Enter each source condition as field=value.');
              return {field:line.slice(0,split).trim(),value:line.slice(split+1).trim()};
            });
            const settings = {index,sourcetype, enabled:enabled.checked, capability:capability.value,
              bindings:Object.fromEntries(Object.entries(fields).filter(([,v]) => v.value.trim()).map(([k,v]) => [k,v.value.trim()])),
              outcomes:Object.fromEntries([['failure',failure.value],['success',success.value]].filter(([,v]) => v !== '')),
              context:conditions};
            const sourceNames = aliases.value.split('\n').map(value => value.trim().replace(/\s+/g, ' ')).filter(Boolean);
            const aliasesChanged = JSON.stringify(sourceNames) !== JSON.stringify(savedAliases);
            if (aliasesChanged) {
              settings.source_aliases = sourceNames;
              settings.expected_source_aliases = savedAliases;
            }
            const notes = readNotes();
            const changed = JSON.stringify(notes) !== JSON.stringify(savedNotes);
            if (changed) {
              settings.field_notes = notes;
              settings.expected_field_notes = savedNotes;
            }
            const res = await fetch(endpoint,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(settings)});
            const receipt = await res.json();
            if (!res.ok) throw new Error(receipt.error || 'Save failed.');
            if (changed) savedNotes = notes;
            if (aliasesChanged) savedAliases = sourceNames;
            status.textContent = 'Saved investigation mapping.';
            if (measure) {
              if (!enabled.checked) status.textContent += ' This mapping is disabled.';
              else if (conditions.length || Object.keys(settings.outcomes).length) status.textContent += ' This mapping applies to a subset of events.';
              else status.textContent += ' Return to Chat and run the question again.';
            }
          } catch (err) {status.textContent = err.message;}
          finally {save.disabled = false;}
        });
      }
      panel.replaceChildren(form);
    } catch (err) {panel.textContent = err.message;}
  }
  window.LegionDomainSettings = {render};
})();
