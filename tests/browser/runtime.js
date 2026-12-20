'use strict';

String.prototype.format = function(...args) {
  let index = 0;
  return String(this).replace(/%[sd]/g, () => String(args[index++]));
};

window._ = value => String(value);
window.__rpcCalls = [];
window.__reloadRequested = false;
window.__mockState = { applyError: '', validateError: '', updateError: '' };

const fixtures = {
  status: {
    ok: true,
    enabled: true,
    configured: true,
    state: 'working',
    message: 'Zarap работает',
    running: true,
    listener: true,
    firewall: true,
    routing: true,
    outbounds: [
      {
        tag: 'out_1', label: 'Нидерланды', in_use: true,
        link: 'vless://123e4567-e89b-42d3-a456-426614174000@proxy.example.test:443?encryption=none&security=reality&type=tcp&sni=cdn.example.test&fp=chrome&pbk=0123456789abcdefghijklmnopqrstuvwxyzABCDE'
      },
      {
        tag: 'out_2', label: 'Германия', in_use: false,
        link: 'vless://123e4567-e89b-42d3-a456-426614174002@de.example.test:443?encryption=none&security=reality&type=tcp&sni=cdn.example.test&fp=chrome&pbk=0123456789abcdefghijklmnopqrstuvwxyzABCDE'
      }
    ],
    rules: [
      { clients: ['00:11:22:33:44:55'], target: 'out_1' },
      { clients: ['10:20:30:40:50:60'], target: 'block' }
    ],
    rulesets: [
      {
        tag: 'rs_1', label: 'Реклама', url: 'https://example.org/geosite.dat',
        kind: 'geosite', categories: ['category-ads-all'], size: 2048,
        in_use: false
      }
    ],
    ruleset_detour: 'out_1',
    ruleset_detour_missing: false,
    ruleset_interval: '1d',
    bootstrap_dns: 'local',
    resolve_all: false,
    tunnel_dns: 'https://1.1.1.1/dns-query',
    cache: { size: 1258291, free: 20971520 },
    dns: { forwarded: 0, unresolved: '', bootstrap: 'local' },
    final: 'direct',
    capture: { interface: 'br-lan', active: true },
    devices: [
      {
        mac: '00:11:22:33:44:55', name: 'Телевизор', ip: '192.168.1.50',
        connected: true, wireless: true, network: 'Home', signal: -48,
        has_static_lease: true, private_mac: false,
        guarded: true, resolved_target: 'out_1'
      },
      {
        mac: '10:20:30:40:50:60', name: 'Планшет', ip: '192.168.1.61',
        connected: true, wireless: true, network: 'Home', signal: -62,
        has_static_lease: true, private_mac: false,
        guarded: true, resolved_target: 'block'
      },
      {
        mac: '02:AA:BB:CC:DD:EE', name: 'Телефон', ip: '192.168.1.72',
        connected: true, wireless: true, network: 'Home', signal: -55,
        has_static_lease: false, private_mac: true,
        guarded: false, resolved_target: 'direct'
      },
      {
        mac: 'AA:BB:CC:DD:EE:FF', name: 'Принтер', ip: '192.168.1.80',
        connected: true, wireless: false,
        has_static_lease: false, private_mac: false,
        guarded: false, resolved_target: 'direct'
      },
      // Associated but never took a lease, so it has neither name nor address
      // and the router offers a free one with the list.
      {
        mac: 'FC:D2:02:D3:28:63', name: 'Устройство FC:D2:02:D3:28:63', ip: '',
        suggested_ip: '192.168.1.90',
        connected: true, wireless: true, network: 'Home', signal: -61,
        has_static_lease: false, private_mac: false,
        guarded: false, resolved_target: 'direct'
      }
    ]
  },
  components: {
	'luci-app-zarap': { installed: '0.1.0-r1', checked: false, update_available: false, candidate: '' },
	'xray-core': { installed: '26.10.0-r1', checked: false, update_available: false, candidate: '' }
  },
  refreshedComponents: {
    'luci-app-zarap': {
      installed: '0.1.0-r1', update_available: true,
      checked: true,
      candidate: '0.2.0-r1'
    },
    'xray-core': {
      installed: '26.10.0-r1', update_available: true,
      checked: true,
      candidate: '26.10.1-r1'
    }
  }
};

function clone(value) {
  return structuredClone(value);
}

const handlers = {
  status: (macs = []) => {
    const status = clone(Object.assign({}, fixtures.status, window.__statusOverride ?? {}));
    for (const mac of macs)
      if (!status.devices.some(item => item.mac === mac))
        status.devices.push({ mac, ip: '', suggested_ip: window.__mockState.suggested });
    return status;
  },
  logs: () => ({ ok: true, logs: window.__logsOverride ?? 'xray запущен\nUUID: [скрыто]\nReality key: [скрыто]' }),
  updates: refresh => (refresh && window.__mockState.updatesRpcStatus != null
    ? window.__mockState.updatesRpcStatus
    : refresh && window.__mockState.updatesError
    ? {
      ok: false,
      error: 'apk не смог обновить списки репозиториев',
      details: window.__mockState.updatesError,
      kind: 'operation_error',
      refresh_code: 1,
      components: clone(fixtures.components)
    }
    : {
      ok: true,
      refresh_code: 0,
      components: clone(refresh ? fixtures.refreshedComponents : fixtures.components)
    }),
  validate: () => window.__mockState.validateError
	? { ok: false, error: window.__mockState.validateError, kind: 'input_error' }
    : { ok: true, outbounds: 2, rules: 2, clients: 2, capture: 'br-lan' },
  apply: () => window.__mockState.applyError
    ? { ok: false, error: window.__mockState.applyError }
    : { ok: true, enabled: true },
  restart: () => ({ ok: true }),
  inspect_ruleset: (url, kind) => window.__mockState.inspectError
    ? { ok: false, error: 'Ошибка загрузки' }
    : { ok: true, size: 4096, categories: kind === 'geoip' ? ['ru', 'telegram']
      : url.includes('v2fly') ? ['youtube', 'openai', 'google', 'google-play'] : ['ru-blocked'] },
  refresh_rulesets: () => window.__mockState.refreshError
    ? {
      ok: false,
      error: window.__mockState.refreshError,
      details: 'Проверьте наборы правил: Реклама (rs_1).',
      kind: 'startup_error'
    }
    : {
      ok: true,
      restarted: window.__mockState.refreshRestarted !== false,
      cache: { size: 2097152, free: 20971520 }
    },
  stop: () => ({ ok: true }),
  update_component: name => window.__mockState.updateError
    ? { ok: false, error: window.__mockState.updateError }
    : { ok: true, component: name }
};

window.rpc = {
  getStatusText(code) {
    return ({ 6: 'Permission denied', 7: 'Timeout' })[code] || 'Unknown error';
  },

  declare(definition) {
    return async (...args) => {
      window.__rpcCalls.push({ object: definition.object, method: definition.method, args: clone(args) });
      const handler = handlers[definition.method];
      if (!handler)
        throw new Error(`Нет RPC mock для ${definition.method}`);
      return handler(...args);
    };
  }
};

function append(parent, value) {
  if (value == null || value === false)
    return;
  // Match LuCI dom.append: bare strings are HTML, strings in arrays are text.
  if (Array.isArray(value)) {
    for (const item of value)
      parent.append(item instanceof Node ? item : document.createTextNode(String(item)));
  } else if (value instanceof Node) {
    parent.append(value);
  } else {
    parent.innerHTML = String(value);
  }
}

window.E = function(tag, attributes, children) {
  if (attributes == null || Array.isArray(attributes) || attributes instanceof Node || typeof attributes !== 'object') {
    children = attributes;
    attributes = {};
  }
  const element = document.createElement(tag);
  Object.entries(attributes).forEach(([name, value]) => {
    if (value == null || value === false)
      return;
    if (name === 'click')
      element.addEventListener('click', value);
    else if (name === 'checked' || name === 'disabled' || name === 'selected')
      // LuCI applies these as attributes, where any value marks them set. The
      // property assignment below would take '' as false.
      element[name] = true;
    else if (name === 'class')
      element.className = value;
    else if (name in element && !name.startsWith('data-'))
      element[name] = value;
    else
      element.setAttribute(name, value);
  });
  append(element, children);
  return element;
};

window.dom = {
  content(element, content) {
    element.replaceChildren();
    append(element, content);
  }
};

window.ui = {
  createHandlerFn(context, handler) {
    return event => Promise.resolve(handler.call(context, event)).catch(error => {
      window.ui.addNotification(null, E('p', {}, error.message), 'error');
    });
  },
  addNotification(_title, content, level) {
    const notice = E('div', { class: `notification ${level}`, 'data-level': level }, content);
    document.querySelector('#notifications').append(notice);
  },
  showModal(title, content) {
    const root = document.querySelector('#modal-root');
    root.replaceChildren(E('div', { id: 'modal', role: 'dialog', 'aria-modal': 'true' }, [
      E('h2', {}, title), ...[content].flat()
    ]));
  },
  hideModal() {
    document.querySelector('#modal-root').replaceChildren();
  }
};

window.view = { extend: definition => definition };
window.L = {
  resolveDefault(promise, fallback) {
    return Promise.resolve(promise).catch(() => fallback);
  }
};
