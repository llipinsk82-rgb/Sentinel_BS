import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import vm from 'node:vm';

const panelSource = readFileSync(
  new URL('../hub/sentinel_bs_hub/panel/static/panel.js', import.meta.url),
  'utf8'
);

function simulateConfigResponse({ status, redirect = null, action = '/panel/hosts/H/config/save', fromConfig = true }) {
  const events = new Map();
  const windowEvents = new Map();
  const counter = { textContent: 'Unsaved config changes' };
  const form = {
    dirty: 'true',
    getAttribute(key) {
      if (key === 'hx-post') return action;
      if (key === 'data-dirty-config') return this.dirty;
      return null;
    },
    setAttribute(key, value) {
      if (key === 'data-dirty-config') this.dirty = value;
    },
    querySelector(selector) {
      return selector === '[data-dirty-count]' ? counter : null;
    },
    closest(selector) {
      return selector === '[data-config-form]' ? this : null;
    },
  };
  const source = fromConfig ? form : { closest() { return null; } };
  const document = {
    body: { addEventListener(type, handler) { events.set(type, handler); } },
    querySelector(selector) {
      if (selector === '[data-config-form]') return form;
      if (selector.includes('data-dirty-config') && form.dirty === 'true') return form;
      return null;
    },
  };
  const window = {
    addEventListener(type, handler) { windowEvents.set(type, handler); },
  };

  vm.runInNewContext(panelSource, { document, window, navigator: {} });
  events.get('htmx:beforeOnLoad')?.({
    target: source,
    detail: {
      elt: source,
      xhr: {
        status,
        getResponseHeader(header) {
          return header === 'HX-Redirect' ? redirect : null;
        },
      },
    },
  });

  let beforeUnloadBlocked = false;
  windowEvents.get('beforeunload')({
    preventDefault() { beforeUnloadBlocked = true; },
    returnValue: null,
  });
  return { dirty: form.dirty, counter: counter.textContent, beforeUnloadBlocked };
}

test('successful config save redirect clears the unsaved guard', () => {
  assert.deepEqual(simulateConfigResponse({
    status: 200, redirect: '/panel/hosts/H/config/edit',
  }), { dirty: 'false', counter: '', beforeUnloadBlocked: false });
});

test('failed or incomplete config saves keep unsaved changes protected', () => {
  for (const response of [
    { status: 422 },
    { status: 409 },
    { status: 503, redirect: '/panel/hosts/H/config/edit' },
    { status: 200 },
  ]) {
    assert.deepEqual(simulateConfigResponse(response), {
      dirty: 'true', counter: 'Unsaved config changes', beforeUnloadBlocked: true,
    });
  }
});

test('redirects from other forms cannot clear config dirty state', () => {
  for (const response of [
    { status: 200, redirect: '/other', fromConfig: false },
    { status: 200, redirect: '/other', action: '/panel/policy/H/review' },
  ]) {
    assert.equal(simulateConfigResponse(response).beforeUnloadBlocked, true);
  }
});
