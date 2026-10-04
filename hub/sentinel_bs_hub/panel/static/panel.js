(() => {
  const warning = () => document.querySelector('.refresh-warning');
  const showWarning = () => {
    const node = warning();
    if (node) node.hidden = false;
  };
  const clearWarning = () => {
    const node = warning();
    if (node) node.hidden = true;
  };

  const markPolicyDirty = (target) => {
    const form = target.closest && target.closest('[data-policy-form]');
    if (!form) return;
    form.setAttribute('data-dirty-policy', 'true');
    const review = document.querySelector('#policy-review');
    if (review && review.innerHTML.trim()) review.replaceChildren();
    const counter = form.querySelector('[data-dirty-count]');
    if (counter) counter.textContent = 'Unsaved policy changes';
  };

  const markConfigDirty = (target) => {
    const form = target.closest && target.closest('[data-config-form]');
    if (!form) return;
    form.setAttribute('data-dirty-config', 'true');
    const review = document.querySelector('#policy-review');
    if (review && review.innerHTML.trim()) review.replaceChildren();
    const validation = document.querySelector('#config-validation');
    if (validation && validation.innerHTML.trim()) validation.replaceChildren();
    const counter = form.querySelector('[data-dirty-count]');
    if (counter) counter.textContent = 'Unsaved config changes';
  };

  const focusPolicyDialog = (root) => {
    const dialog = root.querySelector && root.querySelector('[data-policy-dialog][open]');
    if (!dialog) return;
    const cancel = dialog.querySelector('[data-policy-dialog-cancel]');
    if (cancel) cancel.focus();
  };

  const csvValues = (value) => value.split(',').map((item) => item.trim()).filter(Boolean);
  const lineValues = (value) => value.split(/\r?\n/).map((item) => item.trim()).filter(Boolean);

  const syncPolicyDraft = (form) => {
    const holder = form.querySelector('textarea[name="desired_config_json"]') ||
      form.querySelector('textarea[name="desired_policy_json"]');
    if (!holder) return;
    const draft = JSON.parse(holder.value);
    const domain = form.getAttribute('data-policy-editor');
    if (domain === 'commands') {
      draft.allowed_commands = Array.from(form.querySelectorAll('[data-policy-row="command"]')).map((row) => {
        const subcommands = csvValues(row.querySelector('[data-policy-subcommands]').value);
        return {
          command: row.querySelector('[data-policy-command]').value,
          allowed_subcommands: subcommands.length ? subcommands : null,
          privileged: row.querySelector('[data-policy-privileged]').checked,
        };
      });
    } else if (domain === 'paths') {
      draft.file_ops.paths = Array.from(form.querySelectorAll('[data-policy-row="path"]')).map((row) => ({
        path: row.querySelector('[data-policy-path]').value,
        access: row.querySelector('[data-policy-access]').value,
      }));
    } else if (domain === 'services') {
      const services = Object.create(null);
      const seenServiceNames = new Set();
      form.querySelectorAll('[data-policy-row="service"]').forEach((row) => {
        const name = row.querySelector('[data-policy-service-name]').value;
        if (seenServiceNames.has(name)) throw new Error('Duplicate service name');
        seenServiceNames.add(name);
        Object.defineProperty(services, name, {
          value: {
            unit: row.querySelector('[data-policy-service-unit]').value,
            actions: csvValues(row.querySelector('[data-policy-service-actions]').value),
            privileged: row.querySelector('[data-policy-privileged]').checked,
          },
          enumerable: true,
          writable: true,
          configurable: true,
        });
      });
      draft.services = services;
    } else if (domain === 'capabilities') {
      form.querySelectorAll('[data-policy-feature]').forEach((input) => {
        draft.features[input.getAttribute('data-policy-feature')] = input.checked;
      });
    } else if (domain === 'limits') {
      form.querySelectorAll('[data-policy-limit]').forEach((input) => {
        draft.limits[input.getAttribute('data-policy-limit')] = Number.parseInt(input.value, 10);
      });
    } else if (domain === 'playbooks') {
      const playbooks = Object.create(null);
      const seenPlaybookNames = new Set();
      form.querySelectorAll('[data-policy-row="playbook"]').forEach((row) => {
        const name = row.querySelector('[data-policy-playbook-name]').value;
        if (seenPlaybookNames.has(name)) throw new Error('Duplicate playbook name');
        seenPlaybookNames.add(name);
        Object.defineProperty(playbooks, name, {
          value: {
            description: row.querySelector('[data-policy-playbook-description]').value,
            when: row.querySelector('[data-policy-playbook-when]').value,
            steps: lineValues(row.querySelector('[data-policy-playbook-steps]').value),
            requires: csvValues(row.querySelector('[data-policy-playbook-requires]').value),
            notes: lineValues(row.querySelector('[data-policy-playbook-notes]').value),
          },
          enumerable: true,
          writable: true,
          configurable: true,
        });
      });
      draft.playbooks = playbooks;
    } else if (domain === 'security') {
      draft.security.trusted_fetch_hosts = csvValues(
        form.querySelector('[data-policy-trusted-fetch-hosts]').value
      );
      draft.security.file_url_timeout_seconds = Number.parseInt(
        form.querySelector('[data-policy-security-timeout]').value,
        10
      );
    }
    holder.value = JSON.stringify(draft);
  };

  let pendingPolicyHref = null;
  let pendingConfigHref = null;

  const openDirtyConfigGuard = (href) => {
    const dialog = document.querySelector('[data-config-dirty-dialog]');
    if (!dialog) return false;
    pendingConfigHref = href;
    if (typeof dialog.showModal === 'function') dialog.showModal();
    else dialog.setAttribute('open', '');
    const keep = dialog.querySelector('[data-config-keep]');
    if (keep) keep.focus();
    return true;
  };

  const openDirtyPolicyGuard = (href) => {
    const dialog = document.querySelector('[data-policy-dirty-dialog]');
    if (!dialog) return false;
    pendingPolicyHref = href;
    if (typeof dialog.showModal === 'function') dialog.showModal();
    else dialog.setAttribute('open', '');
    const keep = dialog.querySelector('[data-policy-keep]');
    if (keep) keep.focus();
    return true;
  };

  const addPolicyRow = (button) => {
    const form = button.closest('[data-policy-form]');
    if (!form) return;
    const kind = button.getAttribute('data-policy-add');
    const template = form.querySelector(`[data-policy-template="${kind}"]`);
    const containers = { command: 'commands', path: 'paths', service: 'services', playbook: 'playbooks' };
    const target = form.querySelector(`[data-policy-rows="${containers[kind] || ''}"]`);
    if (!template || !target) return;
    target.appendChild(template.content.cloneNode(true));
    markPolicyDirty(button);
    const rows = target.querySelectorAll('[data-policy-row]');
    const newest = rows[rows.length - 1];
    const first = newest && newest.querySelector('input,select,button');
    if (first) first.focus();
  };

  document.body.addEventListener('htmx:responseError', showWarning);
  document.body.addEventListener('htmx:sendError', showWarning);
  document.body.addEventListener('htmx:timeout', showWarning);
  document.body.addEventListener('htmx:beforeSwap', (event) => {
    const xhr = event.detail && event.detail.xhr;
    if (xhr && xhr.status === 422 && xhr.getResponseHeader('HX-Retarget') === '#config-validation') {
      event.detail.shouldSwap = true;
      event.detail.isError = false;
    }
  });
  document.body.addEventListener('htmx:afterRequest', (event) => {
    if (event.detail && event.detail.successful) clearWarning();
  });
  document.body.addEventListener('htmx:afterSwap', (event) => {
    const target = event.detail && event.detail.target ? event.detail.target : document;
    focusPolicyDialog(target);
    if (target && target.id === 'policy-review') {
      const applied = target.querySelector && target.querySelector('[data-policy-state="applied"]');
      if (applied) {
        const form = document.querySelector('[data-policy-form]');
        if (form) {
          form.setAttribute('data-dirty-policy', 'false');
          const counter = form.querySelector('[data-dirty-count]');
          if (counter) counter.textContent = '';
        }
        const configForm = document.querySelector('[data-config-form]');
        if (configForm) {
          configForm.setAttribute('data-dirty-config', 'false');
          const counter = configForm.querySelector('[data-dirty-count]');
          if (counter) counter.textContent = '';
        }
      }
    }
  });
  const clearUniqueNameValidity = (target) => {
    if (
      target.matches &&
      target.matches('[data-policy-service-name], [data-policy-playbook-name]')
    ) target.setCustomValidity('');
  };
  document.body.addEventListener('input', (event) => {
    clearUniqueNameValidity(event.target);
    markPolicyDirty(event.target);
    markConfigDirty(event.target);
  });
  document.body.addEventListener('change', (event) => {
    clearUniqueNameValidity(event.target);
    markPolicyDirty(event.target);
    markConfigDirty(event.target);
  });
  document.body.addEventListener('submit', (event) => {
    const form = event.target.closest && event.target.closest('[data-policy-form]');
    if (!form) return;
    try {
      syncPolicyDraft(form);
    } catch (error) {
      event.preventDefault();
      const duplicateService = error instanceof Error && error.message === 'Duplicate service name';
      const duplicatePlaybook = error instanceof Error && error.message === 'Duplicate playbook name';
      if (duplicateService || duplicatePlaybook) {
        const selector = duplicateService ? '[data-policy-service-name]' : '[data-policy-playbook-name]';
        const names = Array.from(form.querySelectorAll(selector));
        const seen = new Set();
        const repeated = names.find((input) => seen.has(input.value) || !seen.add(input.value));
        if (repeated) repeated.setCustomValidity(
          duplicateService ? 'Service name must be unique' : 'Playbook name must be unique'
        );
      }
      form.reportValidity();
    }
  }, true);
  const syncPolicyServiceActions = (form) => {
    const service = form.querySelector('[data-policy-service-select]');
    const actions = form.querySelector('[data-policy-service-actions]');
    if (!service || !actions) return;
    const selected = service.options[service.selectedIndex];
    const allowed = new Set(
      ((selected && selected.getAttribute('data-actions')) || '').split(',').filter(Boolean)
    );
    const group = actions.closest('[data-operation-fields]');
    let firstAllowed = null;
    Array.from(actions.options).forEach((option) => {
      const enabled = allowed.has(option.value);
      option.hidden = !enabled;
      option.disabled = !enabled || Boolean(group && group.hidden);
      if (enabled && firstAllowed === null) firstAllowed = option;
    });
    if (!allowed.has(actions.value) && firstAllowed) actions.value = firstAllowed.value;
  };

  const syncOperationsForm = () => {
    const form = document.querySelector('[data-operations-form]');
    if (!form) return;
    const operation = form.querySelector('#operations-operation');
    const host = form.querySelector('#operations-host');
    const typedMode = form.querySelector('#operations-payload-mode-typed');
    const typedRoot = form.querySelector('[data-typed-fields]');
    const advanced = form.querySelector('#operations-advanced-json');
    const payload = form.querySelector('#operations-payload');
    if (!operation || !typedMode || !typedRoot || !advanced || !payload) return;

    const typed = typedMode.checked;
    typedRoot.hidden = !typed;
    advanced.hidden = typed;
    payload.disabled = typed;
    form.querySelectorAll('[data-operation-fields]').forEach((group) => {
      const active = typed && group.getAttribute('data-operation-fields') === operation.value;
      group.hidden = !active;
      group.querySelectorAll('input,select,textarea,button').forEach((control) => {
        control.disabled = !active;
      });
    });
    form.querySelectorAll('[data-operation-common] input, [data-operation-common] select, [data-operation-common] textarea').forEach((control) => {
      control.disabled = !typed;
    });

    syncPolicyServiceActions(form);

    const selectedHost = host ? host.options[host.selectedIndex] : null;
    const capabilityText = host
      ? ((selectedHost && selectedHost.getAttribute('data-capabilities')) || '')
      : (form.getAttribute('data-host-capabilities') || '');
    const capabilities = new Set(capabilityText.split(',').filter(Boolean));
    const fixedHost = form.querySelector('input[name="host_id"]');
    const hostChosen = host ? Boolean(host.value) : Boolean(fixedHost && fixedHost.value);
    operation.querySelectorAll('option[data-required-capability]').forEach((option) => {
      const mismatch = hostChosen && !capabilities.has(option.getAttribute('data-required-capability'));
      option.disabled = mismatch && !option.selected;
    });
    const selectedOperation = operation.options[operation.selectedIndex];
    const required = selectedOperation && selectedOperation.getAttribute('data-required-capability');
    operation.setCustomValidity(
      hostChosen && required && !capabilities.has(required)
        ? `Selected host does not advertise ${required}`
        : ''
    );
  };

  const generateOperationKey = () => {
    const input = document.querySelector('#operations-operation-key');
    if (!input) return;
    const bytes = new Uint8Array(12);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(bytes);
      input.value = `panel-${Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('')}`;
    }
  };

  const copyOperationTarget = (button) => {
    const selector = button.getAttribute('data-copy-target');
    const target = selector && document.querySelector(selector);
    if (!target) return;
    const text = target.textContent || '';
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(() => {});
      return;
    }
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    document.execCommand('copy');
    area.remove();
  };

  document.body.addEventListener('click', (event) => {
    const keyButton = event.target.closest && event.target.closest('[data-operation-key-generate]');
    if (keyButton) {
      generateOperationKey();
      return;
    }
    const copyButton = event.target.closest && event.target.closest('[data-copy-target]');
    if (copyButton) {
      copyOperationTarget(copyButton);
      return;
    }
    const link = event.target.closest && event.target.closest('a[href]');
    const dirtyConfig = document.querySelector('[data-config-form][data-dirty-config="true"]');
    if (link && dirtyConfig && !link.closest('[data-config-dirty-dialog]')) {
      if (openDirtyConfigGuard(link.href)) {
        event.preventDefault();
        return;
      }
    }
    const configKeep = event.target.closest && event.target.closest('[data-config-keep]');
    if (configKeep) {
      const dialog = configKeep.closest('[data-config-dirty-dialog]');
      if (dialog && typeof dialog.close === 'function') dialog.close();
      else if (dialog) dialog.removeAttribute('open');
      pendingConfigHref = null;
      return;
    }
    const configDiscard = event.target.closest && event.target.closest('[data-config-discard]');
    if (configDiscard) {
      if (dirtyConfig) dirtyConfig.setAttribute('data-dirty-config', 'false');
      const href = pendingConfigHref;
      pendingConfigHref = null;
      if (href) window.location.assign(href);
      return;
    }
    const dirty = document.querySelector('[data-policy-form][data-dirty-policy="true"]');
    if (link && dirty && !link.closest('[data-policy-dirty-dialog]')) {
      if (openDirtyPolicyGuard(link.href)) {
        event.preventDefault();
        return;
      }
    }
    const keep = event.target.closest && event.target.closest('[data-policy-keep]');
    if (keep) {
      const dialog = keep.closest('[data-policy-dirty-dialog]');
      if (dialog && typeof dialog.close === 'function') dialog.close();
      else if (dialog) dialog.removeAttribute('open');
      pendingPolicyHref = null;
      return;
    }
    const discard = event.target.closest && event.target.closest('[data-policy-discard]');
    if (discard) {
      if (dirty) dirty.setAttribute('data-dirty-policy', 'false');
      const href = pendingPolicyHref;
      pendingPolicyHref = null;
      if (href) window.location.assign(href);
      return;
    }
    const add = event.target.closest && event.target.closest('[data-policy-add]');
    if (add) {
      addPolicyRow(add);
      return;
    }
    const remove = event.target.closest && event.target.closest('[data-policy-remove]');
    if (remove) {
      const form = remove.closest('[data-policy-form]');
      const row = remove.closest('[data-policy-row]');
      if (row) row.remove();
      if (form) markPolicyDirty(form);
      return;
    }
    const cancel = event.target.closest && event.target.closest('[data-policy-dialog-cancel]');
    if (!cancel) return;
    const dialog = cancel.closest('[data-policy-dialog]');
    if (dialog && typeof dialog.close === 'function') dialog.close();
    else if (dialog) dialog.removeAttribute('open');
  });
  document.body.addEventListener('change', (event) => {
    if (event.target.closest && event.target.closest('[data-operations-form]')) {
      syncOperationsForm();
    }
  });
  syncOperationsForm();
})();

window.addEventListener("beforeunload", (event) => {
  const dirtyPolicy = document.querySelector("[data-dirty-policy='true']");
  const dirtyConfig = document.querySelector("[data-dirty-config='true']");
  if (!dirtyPolicy && !dirtyConfig) return;
  event.preventDefault();
  event.returnValue = "";
});
