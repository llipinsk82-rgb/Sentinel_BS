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

  const markConfigDirty = (target) => {
    const form = target.closest && target.closest('[data-config-form]');
    if (!form) return;
    const selector = form.querySelector('[data-editor-profile]');
    const changed = !editorYaml || editorYaml.value !== initialEditorYaml ||
      (selector && selector.selectedIndex !== initialProfile);
    form.setAttribute('data-dirty-config', changed ? 'true' : 'false');
    const review = document.querySelector('#policy-review');
    if (review && review.innerHTML.trim()) review.replaceChildren();
    const validation = document.querySelector('#config-validation');
    if (validation && validation.innerHTML.trim()) validation.replaceChildren();
    const counter = form.querySelector('[data-dirty-count]');
    if (counter) counter.textContent = changed ? 'Unsaved config changes' : 'Current config loaded';
  };

  const focusPolicyDialog = (root) => {
    const dialog = root.querySelector && root.querySelector('[data-policy-dialog]');
    if (!dialog) return;
    if (!dialog.open) {
      if (typeof dialog.showModal === 'function') dialog.showModal();
      else dialog.setAttribute('open', '');
    }
    const cancel = dialog.querySelector('[data-policy-dialog-cancel]');
    if (cancel) cancel.focus();
  };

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

  document.body.addEventListener('htmx:responseError', showWarning);
  document.body.addEventListener('htmx:sendError', showWarning);
  document.body.addEventListener('htmx:timeout', showWarning);
  document.body.addEventListener('htmx:beforeSwap', (event) => {
    const xhr = event.detail && event.detail.xhr;
    if (xhr && [409, 422, 503].includes(xhr.status) && xhr.getResponseHeader('HX-Retarget') === '#config-validation') {
      event.detail.shouldSwap = true;
      event.detail.isError = false;
      const pending = document.querySelector('#policy-review');
      if (pending) pending.replaceChildren();
    }
  });
  document.body.addEventListener('htmx:beforeOnLoad', (event) => {
    const xhr = event.detail && event.detail.xhr;
    const trigger = event.detail && event.detail.elt ? event.detail.elt : event.target;
    const form = trigger && trigger.closest && trigger.closest('[data-config-form]');
    if (!form || !xhr || xhr.status < 200 || xhr.status >= 300) return;
    const action = form.getAttribute('hx-post') || '';
    if (!action.endsWith('/config/save') || !xhr.getResponseHeader('HX-Redirect')) return;
    form.setAttribute('data-dirty-config', 'false');
    const counter = form.querySelector('[data-dirty-count]');
    if (counter) counter.textContent = '';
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
        const configForm = document.querySelector('[data-config-form]');
        if (configForm) {
          configForm.setAttribute('data-dirty-config', 'false');
          const counter = configForm.querySelector('[data-dirty-count]');
          if (counter) counter.textContent = '';
        }
      }
    }
  });
  document.body.addEventListener('input', (event) => {
    if (event.target.matches('[data-config-yaml]')) {
      const selector = document.querySelector('[data-editor-profile]');
      if (selector) {
        if (event.target.value === initialEditorYaml) selector.selectedIndex = initialProfile;
        else selector.value = 'custom';
      }
    }
    markConfigDirty(event.target);
  });
  const editorYaml = document.querySelector('[data-config-yaml]');
  const initialProfile = document.querySelector('[data-editor-profile]')?.selectedIndex ?? 0;
  const initialEditorYaml = editorYaml ? editorYaml.value : '';
  document.body.addEventListener('change', (event) => {
    if (event.target.matches('[data-editor-profile]') && editorYaml) {
      const option = event.target.options[event.target.selectedIndex];
      editorYaml.value = (option.value === 'current' || option.value === 'custom') ? initialEditorYaml : option.getAttribute('data-editor-yaml') || initialEditorYaml;
    }
    markConfigDirty(event.target);
  });
  document.body.addEventListener('click', (event) => {
    if (event.target.closest('[data-upgrade-profile]') && editorYaml) {
      const selector = document.querySelector('[data-editor-profile]');
      if (selector) {
        selector.value = 'superadmin';
        selector.dispatchEvent(new Event('change', { bubbles: true }));
      }
    }
    if (event.target.closest('[data-editor-current]') && editorYaml) {
      const selector = document.querySelector('[data-editor-profile]');
      if (selector) selector.selectedIndex = initialProfile;
      editorYaml.value = initialEditorYaml;
      markConfigDirty(editorYaml);
    }
  });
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
  const dirtyConfig = document.querySelector("[data-dirty-config='true']");
  if (!dirtyConfig) return;
  event.preventDefault();
  event.returnValue = "";
});
