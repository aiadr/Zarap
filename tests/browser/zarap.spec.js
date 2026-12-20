import { expect, test } from '@playwright/test';

// What the fixture has the router return for a saved connection, rebuilt from
// its section: the page shows this and sends it straight back.
function savedLink(tag) {
  const uuid = tag === 'out_1'
    ? '123e4567-e89b-42d3-a456-426614174000'
    : '123e4567-e89b-42d3-a456-426614174002';
  const host = tag === 'out_1' ? 'proxy.example.test' : 'de.example.test';
  return `vless://${uuid}@${host}:443?encryption=none&security=reality&type=tcp`
    + '&sni=cdn.example.test&fp=chrome&pbk=0123456789abcdefghijklmnopqrstuvwxyzABCDE';
}

const validLink = 'vless://123e4567-e89b-42d3-a456-426614174000@proxy.example.test:443?encryption=none&security=reality&sni=cdn.example.test&fp=chrome&pbk=0123456789abcdefghijklmnopqrstuvwxyzABCDE&type=tcp';

async function openZarap(page) {
  await page.goto('/');
  await expect.poll(() => page.locator('body').getAttribute('data-ready')).toBe('true');
}

// Components and the log live on the second tab; configuration is on the first.
async function openMaintenance(page) {
  await page.getByRole('link', { name: 'Обслуживание' }).click();
  await expect(page.locator('#zarap-tab-maintenance')).toBeVisible();
}

// Аргументы apply читаются по имени, а не по номеру: новый параметр сдвигает
// все позиции за собой, и тест ломается там, где ничего не менялось. Порядок
// один в один повторяет объявление rpc в overview.js.
const APPLY_ARGS = ['enabled', 'outbounds', 'rules', 'rulesets', 'ruleset_detour',
                    'ruleset_interval', 'bootstrap_dns', 'resolve_all', 'tunnel_dns', 'full_tunnel_dns',
                    'clients', 'final'];

function applyArgs(call) {
  return Object.fromEntries(APPLY_ARGS.map((name, index) => [name, call.args[index]]));
}

test('keeps the original lease when moving a blocked device rule', async ({ page }) => {
  await page.addInitScript(() => {
    window.__statusOverride = {
      rules: [
        { clients: [], domains: ['keep.test'], target: 'out_1' },
        { clients: ['10:20:30:40:50:60'], target: 'block' }
      ]
    };
  });
  await openZarap(page);
  const rows = page.locator('#zarap-rules-body tr');
  await expect(page.locator('tr[data-mac="10:20:30:40:50:60"]')).toContainText('kill switch');
  await rows.nth(1).getByRole('button', { name: '↑' }).click();
  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  const apply = applyArgs(await page.evaluate(() => window.__rpcCalls.find(call => call.method === 'apply')));
  expect(apply.clients).toEqual([{ mac: '10:20:30:40:50:60', name: 'Планшет', ip: '192.168.1.61' }]);
  expect(apply.rules[0]).toEqual({
    clients: ['10:20:30:40:50:60'], domains: [], rule_sets: [], ip_cidr: [], ports: [], network: '', target: 'block'
  });
});

test('renders status and enforces private MAC restriction', async ({ page }) => {
  await openZarap(page);

  await expect(page.getByRole('heading', { name: 'Zarap' })).toBeVisible();
  await expect(page.getByText('xray работает')).toBeVisible();
  await expect(page.getByText('TProxy слушает')).toBeVisible();
  await expect(page.getByText('kill switch активен')).toBeVisible();
  await expect(page.getByText('маршрутизация активна')).toBeVisible();

  await expect(page.getByText('Захват трафика: интерфейс br-lan')).toBeVisible();

  // Configuration opens first; maintenance is a click away.
  await expect(page.locator('#zarap-tab-setup')).toBeVisible();
  await expect(page.locator('#zarap-tab-maintenance')).toBeHidden();

  await expect(page.locator('#zarap-devices tbody tr')).toHaveCount(5);
  const privateDevice = page.locator('tr[data-mac="02:AA:BB:CC:DD:EE"]');
  await expect(privateDevice).toContainText('Приватный MAC');
  // Not named by any rule, so it carries no lease to edit and no kill switch.
  await expect(privateDevice.locator('input[data-field="ip"]')).toHaveCount(0);
  await expect(privateDevice).not.toContainText('kill switch');

  const guarded = page.locator('tr[data-mac="00:11:22:33:44:55"]');
  await expect(guarded).toContainText('kill switch');
  await expect(guarded).toContainText('Нидерланды');
  await expect(guarded.locator('input[data-field="ip"]')).toHaveValue('192.168.1.50');

  await expect(page.locator('#zarap-outbounds tbody tr')).toHaveCount(2);
  await expect(page.locator('#zarap-rules tbody tr')).toHaveCount(2);
  await expect(page.getByText('Остальной трафик: напрямую')).toBeVisible();

  // The link is on the page but folded away: a screenshot of the table catches
  // the row, not the uuid or the Reality key.
  await expect(page.locator('body')).not.toContainText('123e4567-e89b-42d3-a456-426614174000');
  await expect(page.locator('body')).not.toContainText('0123456789abcdefghijklmnopqrstuvwxyzABCDE');
  await expect(page.locator('tr[data-tag="out_1"] code[data-field="link"]')).toHaveText(/^vless:\/\/•+$/);

  const calls = await page.evaluate(() => window.__rpcCalls);
  expect(calls.some(call => call.method === 'devices')).toBe(false);
});

test('sends the leases of guarded devices and the connections as they stand', async ({ page }) => {
  await openZarap(page);

  const tablet = page.locator('tr[data-mac="10:20:30:40:50:60"]');
  await tablet.locator('input[data-field="name"]').fill('Планшет ребёнка');
  await tablet.locator('input[data-field="ip"]').fill('192.168.1.62');

  await page.getByRole('button', { name: 'Проверить конфигурацию', exact: true }).click();
  await expect(page.getByText('Конфигурация корректна')).toBeVisible();

  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  const calls = await page.evaluate(() => window.__rpcCalls);
  const apply = applyArgs(calls.find(call => call.method === 'apply'));
  expect(apply.enabled).toBe(true);
  // Saved or added a moment ago, a connection goes out the same way: its tag,
  // its name and its link.
  expect(apply.outbounds).toEqual([
    { tag: 'out_1', label: 'Нидерланды', link: savedLink('out_1') },
    { tag: 'out_2', label: 'Германия', link: savedLink('out_2') }
  ]);
  // Every condition goes back, including the ones the page cannot edit yet:
  // what is submitted is the list held here, so anything dropped on the way in
  // would be deleted from the router on the way out.
  expect(apply.rules).toEqual([
    { clients: ['00:11:22:33:44:55'], domains: [], rule_sets: [], ip_cidr: [], ports: [], network: '', target: 'out_1' },
    { clients: ['10:20:30:40:50:60'], domains: [], rule_sets: [], ip_cidr: [], ports: [], network: '', target: 'block' }
  ]);
  // Only devices a rule names carry a lease.
  expect(apply.clients).toEqual([
    { mac: '00:11:22:33:44:55', name: 'Телевизор', ip: '192.168.1.50' },
    { mac: '10:20:30:40:50:60', name: 'Планшет ребёнка', ip: '192.168.1.62' }
  ]);
  expect(apply.clients.some(client => client.mac === '02:AA:BB:CC:DD:EE')).toBe(false);
  expect(apply.final).toBe('direct');
});

test('shows backend validation errors without applying configuration', async ({ page }) => {
  await openZarap(page);
  await page.evaluate(() => { window.__mockState.validateError = 'MVP поддерживает только транспорт TCP'; });
  await page.getByRole('button', { name: 'Проверить конфигурацию', exact: true }).click();

  await expect(page.getByText('MVP поддерживает только транспорт TCP')).toBeVisible();
  await expect(page.getByText(/Ошибка входных данных/)).toBeVisible();
  const calls = await page.evaluate(() => window.__rpcCalls);
  expect(calls.some(call => call.method === 'apply')).toBe(false);
});

test('adds a connection without the router and lets a rule use it', async ({ page }) => {
  await openZarap(page);

  await page.getByLabel('Добавить подключение').fill(validLink);
  await page.locator('#zarap-add-outbound').click();
  await expect(page.getByText(/Подключение добавлено/)).toBeVisible();

  // Listed at once, marked as living only on this page until an apply.
  const added = page.locator('tr[data-tag="out_3"]');
  await expect(added).toContainText('не сохранено');
  // Emptied, or the same link would go out a second time as another connection.
  await expect(page.getByLabel('Добавить подключение')).toHaveValue('');

  // Nothing reached the router: the whole thing happened in the page.
  let calls = await page.evaluate(() => window.__rpcCalls);
  expect(calls.every(call => ['status', 'updates', 'logs'].includes(call.method))).toBe(true);

  // The point of adding before applying: a rule can point at it now.
  await page.getByRole('button', { name: 'Добавить правило' }).click();
  const rule = page.locator('#zarap-rules-body tr[data-rule="2"]');
  await rule.getByRole('button', { name: 'Устройства…' }).click();
  await page.locator('#zarap-picker input[data-mac="AA:BB:CC:DD:EE:FF"]').check();
  await page.getByRole('button', { name: 'Готово' }).click();
  await rule.locator('select').selectOption('out_3');

  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  calls = await page.evaluate(() => window.__rpcCalls);
  const apply = applyArgs(calls.find(call => call.method === 'apply'));
  // Nameless until the router reads the link, and sent alongside the saved ones
  // in exactly the same shape.
  expect(apply.outbounds).toContainEqual({ tag: 'out_3', label: '', link: validLink });
  expect(apply.rules).toContainEqual(
    { clients: ['AA:BB:CC:DD:EE:FF'], domains: [], rule_sets: [], ip_cidr: [], ports: [], network: '', target: 'out_3' });
});

test('keeps a link folded away until it is asked for', async ({ page }) => {
  await openZarap(page);

  const row = page.locator('tr[data-tag="out_1"]');
  const link = row.locator('code[data-field="link"]');
  await expect(link).toHaveText(/^vless:\/\/•+$/);

  await row.getByRole('button', { name: 'Показать' }).click();
  await expect(link).toHaveText(savedLink('out_1'));

  await row.getByRole('button', { name: 'Скрыть' }).click();
  await expect(link).toHaveText(/^vless:\/\/•+$/);
});

test('refuses to apply a link that was never added', async ({ page }) => {
  await openZarap(page);

  await page.getByLabel('Добавить подключение').fill(validLink);
  await page.getByRole('button', { name: 'Сохранить и применить' }).click();

  // The field is not what gets submitted, so dropping it silently would lose
  // the connection the user thought they were saving.
  await expect(page.getByText(/подключение ещё не добавлено/)).toBeVisible();
  const calls = await page.evaluate(() => window.__rpcCalls);
  expect(calls.some(call => call.method === 'apply')).toBe(false);
});

test('refreshes both components and confirms each update separately', async ({ page }) => {
  await openZarap(page);
  await openMaintenance(page);
  await expect(page.getByRole('button', { name: 'Обновить' })).toHaveCount(0);

  await page.getByRole('button', { name: 'Проверить обновления' }).click();
  await expect(page.getByText('Списки репозиториев обновлены')).toBeVisible();
  await expect(page.locator('#zarap-components-body').getByRole('button', { name: 'Обновить' })).toHaveCount(2);

  const zarapRow = page.locator('#zarap-components-body tr').filter({ hasText: 'Zarap' });
  await zarapRow.getByRole('button', { name: 'Обновить' }).click();
  await expect(page.getByRole('dialog')).toContainText('APK обновит только компонент Zarap');
  await page.getByRole('dialog').getByRole('button', { name: 'Отмена' }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);

  let calls = await page.evaluate(() => window.__rpcCalls);
  expect(calls.some(call => call.method === 'update_component')).toBe(false);

  await zarapRow.getByRole('button', { name: 'Обновить' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Обновить' }).click();
  await expect(page.getByText('Zarap обновлён')).toBeVisible();

  calls = await page.evaluate(() => window.__rpcCalls);
  const update = calls.find(call => call.method === 'update_component');
  expect(update.args).toEqual(['luci-app-zarap']);
  expect(calls.filter(call => call.method === 'updates' && call.args[0] === true)).toHaveLength(1);
});

test('copies the scrubbed log to the clipboard', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await openZarap(page);
  await openMaintenance(page);

  await page.getByRole('button', { name: 'Скопировать журнал' }).click();
  await expect(page.getByText('Журнал скопирован в буфер обмена')).toBeVisible();

  const clipboard = await page.evaluate(() => navigator.clipboard.readText());
  expect(clipboard).toContain('xray запущен');
  expect(clipboard).toContain('[скрыто]');
});

test('shows what apk reported when the update check fails', async ({ page }) => {
  await openZarap(page);
  await openMaintenance(page);
  await page.evaluate(() => {
    window.__mockState.updatesError = 'ERROR: unable to select packages: no repositories available';
  });

  await page.getByRole('button', { name: 'Проверить обновления' }).click();

  await expect(page.getByText('apk не смог обновить списки репозиториев')).toBeVisible();
  await expect(page.getByText('no repositories available')).toBeVisible();
  await expect(page.getByText('Неизвестная ошибка')).toHaveCount(0);
});

test('keeps an action pair aligned instead of at opposite edges', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await openZarap(page);

  const check = page.getByRole('button', { name: 'Проверить конфигурацию', exact: true });
  const apply = page.getByRole('button', { name: 'Сохранить и применить' });
  const checkBox = await check.boundingBox();
  const applyBox = await apply.boundingBox();

  // The theme floats the neutral button left while the save button stays
  // right-aligned; both must end up against the same edge instead.
  expect(Math.abs(checkBox.x + checkBox.width - (applyBox.x + applyBox.width))).toBeLessThan(2);
});

test('names the failure when the update RPC itself does not complete', async ({ page }) => {
  await openZarap(page);
  await openMaintenance(page);
  // A failed ubus call resolves with the status code, not an object.
  await page.evaluate(() => { window.__mockState.updatesRpcStatus = 7; });

  await page.getByRole('button', { name: 'Проверить обновления' }).click();

  await expect(page.getByText('Запрос к роутеру не выполнен')).toBeVisible();
  await expect(page.getByText(/Timeout \(7\)/)).toBeVisible();
  await expect(page.getByText('Неизвестная ошибка')).toHaveCount(0);
});

test('keeps showing the kill switch while Zarap is switched off', async ({ page }) => {
  // The kill switch holds regardless of the master switch, so hiding its
  // badges here told the user the device was free when it was still blocked.
  await page.addInitScript(() => {
    window.__statusOverride = { enabled: false, running: false, listener: false, routing: false };
  });
  await openZarap(page);

  await expect(page.getByText('kill switch активен')).toBeVisible();
  const held = page.locator('tr[data-mac="00:11:22:33:44:55"]');
  await expect(held).toContainText('kill switch');
});

test('shows conditions by destination and hands them back untouched', async ({ page }) => {
  // Ranges, ports and protocol can only be written in /etc/config/zarap for
  // now. The page still submits the whole rule list, so a condition it failed
  // to carry would be a condition deleted by the next save — and a rule shown
  // as if it covered everything the device does would be a lie in the meantime.
  await page.addInitScript(() => {
    window.__statusOverride = {
      rulesets: [
        { tag: 'rs_1', label: 'Реклама', url: 'https://example.org/geosite.dat',
          kind: 'geosite', categories: ['category-ads-all'], size: 2048,
          in_use: true }
      ],
      ruleset_detour: 'direct',
      ruleset_interval: '1d',
      rules: [
        { clients: ['00:11:22:33:44:55'], domains: ['youtube.com'],
          rule_sets: ['rs_1:category-ads-all'], ip_cidr: ['149.154.160.0/20'],
          ports: ['443', '1000:2000'], network: 'udp', target: 'out_1' },
        { clients: ['10:20:30:40:50:60'], target: 'block' }
      ]
    };
  });
  await openZarap(page);

  const conditioned = page.locator('#zarap-rules-body tr[data-rule="0"]');
  await expect(conditioned.locator('[data-field="destination"]'))
    .toHaveText('youtube.com · Реклама [category-ads-all] · 149.154.160.0/20 · порт 443, 1000:2000 · udp');
  await expect(page.locator('#zarap-rules-body tr[data-rule="1"] [data-field="destination"]'))
    .toHaveText('любой адрес');

  // The device is named by a rule that only covers part of its traffic, so the
  // column says where the rest goes and which rule catches the part.
  const tv = page.locator('tr[data-mac="00:11:22:33:44:55"]');
  await expect(tv.locator('[data-field="target"]')).toContainText('напрямую');
  await expect(tv.locator('[data-field="partial"]')).toHaveText(' кроме правил 1');

  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  const calls = await page.evaluate(() => window.__rpcCalls);
  const sent = applyArgs(calls.find(call => call.method === 'apply'));
  expect(sent.rulesets).toEqual([
    { tag: 'rs_1', label: 'Реклама', url: 'https://example.org/geosite.dat',
      kind: 'geosite' }
  ]);
  expect(sent.ruleset_detour).toEqual('direct');
  expect(sent.ruleset_interval).toEqual('1d');
  expect(sent.rules).toEqual([
    { clients: ['00:11:22:33:44:55'], domains: ['youtube.com'],
      rule_sets: ['rs_1:category-ads-all'], ip_cidr: ['149.154.160.0/20'],
      ports: ['443', '1000:2000'], network: 'udp', target: 'out_1' },
    { clients: ['10:20:30:40:50:60'], domains: [], rule_sets: [], ip_cidr: [], ports: [], network: '', target: 'block' }
  ]);
});

test('edits the destination of a rule and sends what was typed', async ({ page }) => {
  await openZarap(page);

  const rule = page.locator('#zarap-rules-body tr[data-rule="0"]');
  await rule.getByRole('button', { name: 'Куда…' }).click();

  await page.locator('textarea[data-field="Домены"]').fill('YouTube.com\n.googlevideo.com');
  await page.locator('textarea[data-field="Диапазоны адресов"]').fill('149.154.160.0/20');
  await page.locator('textarea[data-field="Порты"]').fill('443\n1000:2000');
  await page.locator('select[data-field="network"]').selectOption('udp');
  await page.locator('input[data-ruleset="rs_1"]').check();
  await page.locator('button[data-action="save-destination"]').click();

  // Записи нормализуются так же, как их принял бы роутер.
  await expect(rule.locator('[data-field="destination"]'))
    .toHaveText('youtube.com, .googlevideo.com · Реклама [category-ads-all] · 149.154.160.0/20 · порт 443, 1000:2000 · udp');

  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  const calls = await page.evaluate(() => window.__rpcCalls);
  expect(applyArgs(calls.find(call => call.method === 'apply')).rules[0]).toEqual({
    clients: ['00:11:22:33:44:55'],
    domains: ['youtube.com', '.googlevideo.com'],
    rule_sets: ['rs_1:category-ads-all'],
    ip_cidr: ['149.154.160.0/20'],
    ports: ['443', '1000:2000'],
    network: 'udp',
    target: 'out_1'
  });
});

test('refuses a domain that is not one, in the words the router would use', async ({ page }) => {
  // Круг запроса ради опечатки никому не нужен, а формулировка должна совпадать
  // с той, что вернул бы бэкенд, иначе это выглядит как две разные ошибки.
  await openZarap(page);
  await page.locator('#zarap-rules-body tr[data-rule="0"]')
    .getByRole('button', { name: 'Куда…' }).click();

  await page.locator('textarea[data-field="Домены"]').fill('*.example.com');
  await page.locator('button[data-action="save-destination"]').click();
  await expect(page.getByText(/Звёздочка не нужна/)).toBeVisible();

  await page.locator('textarea[data-field="Домены"]').fill('https://example.com');
  await page.locator('button[data-action="save-destination"]').click();
  await expect(page.getByText(/без схемы и пути/)).toBeVisible();

  await page.locator('textarea[data-field="Домены"]').fill('example.com');
  await page.locator('textarea[data-field="Диапазоны адресов"]').fill('2001:db8::/32');
  await page.locator('button[data-action="save-destination"]').click();
  await expect(page.getByText(/IPv6-диапазон/)).toBeVisible();

  // Ничего не сохранилось: окно осталось открытым, правило нетронуто.
  const calls = await page.evaluate(() => window.__rpcCalls);
  expect(calls.some(call => call.method === 'apply')).toBe(false);
});

test('requires HTTPS and accepts a DAT endpoint without a file extension', async ({ page }) => {
  await openZarap(page);
  const url = page.locator('#zarap-ruleset-url');
  await url.fill('http://example.org/geo.dat');
  await page.locator('#zarap-add-ruleset').click();
  await expect(page.locator('#notifications .error')).toContainText('https://');
  await expect(url).toBeFocused();
  await expect(page.locator('tr[data-ruleset="rs_2"]')).toHaveCount(0);
  await url.fill('https://example.org/<geo>.dat');
  await page.locator('#zarap-add-ruleset').click();
  await expect(page.locator('#notifications .error').last()).toContainText('угловые скобки');
  await expect(url).toBeFocused();
  expect(await page.evaluate(() => window.__rpcCalls.some(call => call.method === 'inspect_ruleset'))).toBe(false);
  await url.fill('https://example.org/download?rev=1');
  await page.locator('#zarap-add-ruleset').click();
  await expect(page.locator('tr[data-ruleset="rs_2"]')).toContainText('geosite · 4 КиБ');
});

test('adds a rule set and points a rule at it', async ({ page }) => {
  await openZarap(page);

  await page.locator('#zarap-ruleset-url').fill('https://example.org/blocked.dat');
  await page.locator('#zarap-ruleset-kind').selectOption('geosite');
  await page.locator('#zarap-ruleset-label').fill('Заблокированное');
  await page.locator('#zarap-add-ruleset').click();

  const added = page.locator('tr[data-ruleset="rs_2"]');
  await expect(added).toContainText('Заблокированное');
  await expect(added).toContainText('категорий: 1');
  // Подключение и расписание выбираются один раз на все списки, а не в строке списка.
  await expect(added).not.toContainText('Нидерланды');
  await expect(page.locator('#zarap-ruleset-detour')).toHaveValue('out_1');
  await expect(page.locator('#zarap-ruleset-interval')).toHaveValue('1d');

  // Предпросмотр не сохраняет конфигурацию.
  let calls = await page.evaluate(() => window.__rpcCalls);
  expect(calls.every(call => ['status', 'updates', 'logs', 'inspect_ruleset'].includes(call.method))).toBe(true);

  const rule = page.locator('#zarap-rules-body tr[data-rule="1"]');
  await rule.getByRole('button', { name: 'Куда…' }).click();
  await page.locator('input[data-ruleset="rs_2"]').check();
  await page.locator('button[data-action="save-destination"]').click();
  await expect(rule.locator('[data-field="destination"]')).toHaveText('Заблокированное [ru-blocked]');

  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  calls = await page.evaluate(() => window.__rpcCalls);
  const apply = applyArgs(calls.find(call => call.method === 'apply'));
  expect(apply.rulesets).toContainEqual({
    tag: 'rs_2', label: 'Заблокированное', url: 'https://example.org/blocked.dat',
    kind: 'geosite'
  });
  expect(apply.ruleset_detour).toEqual('out_1');
  expect(apply.ruleset_interval).toEqual('1d');
  expect(apply.rules[1].rule_sets).toEqual(['rs_2:ru-blocked']);
});

test('picks the download connection and schedule once for every list', async ({ page }) => {
  // Подключение и расписание автообновления у geodata в xray-core общие на все
  // списки: в таблице списков этих колонок нет, оба выбора лежат под таблицей.
  await openZarap(page);

  const detour = page.locator('#zarap-ruleset-detour');
  const interval = page.locator('#zarap-ruleset-interval');
  await expect(detour).toHaveValue('out_1');
  await expect(interval).toHaveValue('1d');
  await expect(page.locator('#zarap-rulesets thead')).not.toContainText('Скачивать через');
  await expect(page.locator('#zarap-rulesets thead')).not.toContainText('Обновлять');

  await detour.selectOption('direct');
  await interval.selectOption('12h');
  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  const calls = await page.evaluate(() => window.__rpcCalls);
  const apply = applyArgs(calls.find(call => call.method === 'apply'));
  expect(apply.ruleset_detour).toEqual('direct');
  expect(apply.ruleset_interval).toEqual('12h');
  expect(apply.rulesets.every(ruleset => !('detour' in ruleset) && !('update_interval' in ruleset))).toBe(true);
});

test('names the host that would not resolve, next to the field that fixes it', async ({ page }) => {
  // Отказ резолвера — единственная поломка, которая выглядит как здоровье:
  // соединения устанавливаются, ошибок нет, и ничего не работает. Пока страница
  // об этом молчала, догадаться до причины можно было только вручную.
  await page.addInitScript(() => {
    window.__statusOverride = {
      bootstrap_dns: 'https://1.1.1.1/dns-query',
      dns: { forwarded: 0, unresolved: 'cdn1.aidar.one', bootstrap: 'https://1.1.1.1/dns-query' }
    };
  });
  await openZarap(page);

  const note = page.locator('[data-field="bootstrap-unresolved"]');
  await expect(note).toContainText('cdn1.aidar.one');
  // Резолвер назван вместе с именем: без него сообщение отправляет искать
  // поломку в подключении, а чинится она полем на этой же странице.
  await expect(note).toContainText('https://1.1.1.1/dns-query');
});

test('says nothing about the resolver while names resolve', async ({ page }) => {
  await openZarap(page);
  await expect(page.locator('[data-field="bootstrap-unresolved"]')).toHaveCount(0);
});

test('hands the household DNS over only when asked, and says the cost', async ({ page }) => {
  // Переключатель меняет DNS всей сети, поэтому по умолчанию он выключен и
  // существующая установка ничего не замечает.
  await openZarap(page);

  const box = page.locator('#zarap-resolve-all');
  await expect(box).not.toBeChecked();
  // Цена названа рядом с переключателем, а не в документации.
  await expect(page.getByText(/внешних имён в сети нет/)).toBeVisible();
  await expect(page.getByText(/возвращаются при выключении Zarap/)).toBeVisible();

  await box.check();
  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  const calls = await page.evaluate(() => window.__rpcCalls);
  const apply = applyArgs(calls.find(call => call.method === 'apply'));
  expect(apply.resolve_all).toBe(true);
});

test('sends the resolver used inside the tunnel', async ({ page }) => {
  // Он стоял константой, и довод «через туннель выбор ничего не решает» был
  // утверждением о чужой сети.
  await openZarap(page);
  const field = page.locator('#zarap-tunnel-dns');
  await expect(field).toHaveValue('https://1.1.1.1/dns-query');

  await field.fill('tcp://9.9.9.9');
  const dot = page.locator('#zarap-full-tunnel-dns');
  await expect(dot).toHaveValue('tls://1.1.1.1:853#one.one.one.one');
  await page.getByRole('button', { name: 'Quad9', exact: true }).click();
  await expect(dot).toHaveValue('tls://9.9.9.9:853#dns.quad9.net');
  await page.getByRole('button', { name: 'Cloudflare', exact: true }).click();
  await expect(dot).toHaveValue('tls://1.1.1.1:853#one.one.one.one');
  await dot.fill('tls://192.0.2.5:8853#resolver.test');
  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  const calls = await page.evaluate(() => window.__rpcCalls);
  expect(applyArgs(calls.find(call => call.method === 'apply')).full_tunnel_dns)
    .toEqual('tls://192.0.2.5:8853#resolver.test');
  expect(applyArgs(calls.find(call => call.method === 'apply')).tunnel_dns)
    .toEqual('tcp://9.9.9.9');
});

test('sends the resolver chosen for the address of the server', async ({ page }) => {
  // DoH до 1.1.1.1 закрывают ровно те провайдеры, ради которых Zarap и ставят,
  // и тогда имя сервера не разрешается вовсе. Подставить свой резолвер — это
  // единственный рычаг, и он должен уезжать на роутер.
  await openZarap(page);

  const field = page.locator('#zarap-bootstrap-dns');
  await expect(field).toHaveValue('local');

  await field.fill('udp://192.168.1.1');
  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  const calls = await page.evaluate(() => window.__rpcCalls);
  const apply = applyArgs(calls.find(call => call.method === 'apply'));
  expect(apply.bootstrap_dns).toEqual('udp://192.168.1.1');
});

test('the router decides what a bad resolver says, not the page', async ({ page }) => {
  // Разбирает адрес backend, и его же словами ошибка приезжает обратно:
  // страница не должна заводить вторую проверку, расходящуюся с первой.
  await openZarap(page);
  await page.evaluate(() => {
    window.__mockState.applyError = 'Bootstrap DNS: нужен IPv4-адрес, а не имя dns.example';
  });

  await page.locator('#zarap-bootstrap-dns').fill('https://dns.example');
  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Bootstrap DNS: нужен IPv4-адрес, а не имя dns.example')).toBeVisible();

  // Что бы страница ни думала об адресе, уехал он как набран: судит роутер.
  const calls = await page.evaluate(() => window.__rpcCalls);
  const apply = applyArgs(calls.find(call => call.method === 'apply'));
  expect(apply.bootstrap_dns).toEqual('https://dns.example');
});

test('says so when the connection the lists download through is gone', async ({ page }) => {
  // Подключение удалили, а выбор на него остался: списки просто перестанут
  // обновляться, и молчать об этом нельзя.
  await page.addInitScript(() => {
    window.__statusOverride = { ruleset_detour: 'out_9' };
  });
  await openZarap(page);

  await expect(page.locator('[data-field="ruleset-detour-missing"]'))
    .toHaveText('подключение удалено — списки не обновятся');
  // Значение не подменяется на direct: это увело бы загрузку туда, где
  // источник и заблокирован, — молча.
  await expect(page.locator('#zarap-ruleset-detour')).toHaveValue('out_9');
});

test('refuses to delete a rule set a rule still points at', async ({ page }) => {
  await openZarap(page);

  const rule = page.locator('#zarap-rules-body tr[data-rule="0"]');
  await rule.getByRole('button', { name: 'Куда…' }).click();
  await page.locator('input[data-ruleset="rs_1"]').check();
  await page.locator('button[data-action="save-destination"]').click();

  const remove = page.locator('tr[data-ruleset="rs_1"] button[data-action="remove-ruleset"]');
  await expect(remove).toBeDisabled();
  await expect(remove).toHaveAttribute('title', /правило 1/);
});

test('blocking everything for the whole LAN is confirmed first', async ({ page }) => {
  // Правило без устройств действует на весь дом, и «заблокировать» в нём —
  // это «этого не будет ни у кого».
  await openZarap(page);

  await page.getByRole('button', { name: 'Добавить правило' }).click();
  const added = page.locator('#zarap-rules-body tr[data-rule="2"]');
  await added.getByRole('button', { name: 'Куда…' }).click();
  await page.locator('textarea[data-field="Домены"]').fill('example.com');
  await page.locator('button[data-action="save-destination"]').click();

  await added.locator('select').selectOption('block');
  await expect(page.getByText('Заблокировать для всех?')).toBeVisible();
  await page.getByRole('button', { name: 'Отмена' }).click();
  await expect(page.locator('#zarap-rules-body tr[data-rule="2"] select')).not.toHaveValue('block');
});

test('says whether names are resolved through the proxy', async ({ page }) => {
  // Доменное правило меняет путь, но не точку назначения, поэтому без резолва
  // через прокси оно обходит только DPI — и молчать об этом нельзя.
  await openZarap(page);
  await expect(page.locator('#zarap-dns-note')).toContainText('не спасает, если домен блокируется в DNS');

  await page.addInitScript(() => { window.__statusOverride = { dns: { forwarded: 3 } }; });
  await page.reload();
  await expect.poll(() => page.locator('body').getAttribute('data-ready')).toBe('true');
  await expect(page.locator('#zarap-dns-note')).toContainText('резолвится имён: 3');
});

test('says how much room the rule set cache leaves', async ({ page }) => {
  await page.addInitScript(() => {
    window.__statusOverride = { cache: { size: 6291456, free: 4194304 } };
  });
  await openZarap(page);

  await expect(page.locator('#zarap-cache')).toContainText('6.0 МиБ');
  await expect(page.locator('[data-field="cache-warning"]')).toBeVisible();
});

async function withActiveSource(page, enabled = true) {
  await page.addInitScript(enabled => {
    window.__statusOverride = { enabled, rulesets: [
      { tag: 'rs_1', label: 'Реклама', url: 'https://example.org/geosite.dat',
        kind: 'geosite', categories: ['category-ads-all'], size: 2048, in_use: true }
    ] };
  }, enabled);
}

test('forces every list to be downloaded again', async ({ page }) => {
  // Ждать интервала нечего, когда список поправили на источнике или он не
  // скачался, пока роутер был без интернета. Обновляются все списки сразу.
  await withActiveSource(page);
  await openZarap(page);

  const button = page.locator('#zarap-refresh-rulesets');
  await expect(button).toBeEnabled();
  await button.click();

  await expect(page.getByText('Списки скачаны заново')).toBeVisible();
  const calls = await page.evaluate(() => window.__rpcCalls);
  expect(calls.filter(call => call.method === 'refresh_rulesets')).toHaveLength(1);
  // Размер кэша приезжает в ответе, поэтому строка про место обновляется без
  // перезагрузки страницы — а с ней остались бы несохранённые правки.
  await expect(page.locator('#zarap-cache')).toContainText('2.0 МиБ');
  await expect(button).toBeEnabled();
  await expect(button).toHaveText('Обновить списки сейчас');
});

test('says the lists will be updated without starting xray when Zarap is off', async ({ page }) => {
  await withActiveSource(page, false);
  await openZarap(page);
  // runtime.js пересоздаёт __mockState при загрузке, поэтому ответ мока
  // настраивается после неё, как и в остальных тестах.
  await page.evaluate(() => { window.__mockState.refreshRestarted = false; });

  await expect(page.locator('#zarap-ruleset-refresh')).toContainText('Zarap выключен');
  await page.locator('#zarap-refresh-rulesets').click();
  await expect(page.getByText('Файлы списков (.dat) обновлены')).toBeVisible();
});

test('keeps the old lists when the refresh cannot reach their source', async ({ page }) => {
  // Обновление списка не должно стоить дому интернета: роутер возвращает
  // прежние файлы, а страница обязана сказать, что нового списка нет.
  await withActiveSource(page);
  await openZarap(page);
  await page.evaluate(() => {
    window.__mockState.refreshError = 'Списки не обновились: xray не поднялся с новыми файлами. Прежние файлы возвращены, служба работает на них';
  });

  await page.locator('#zarap-refresh-rulesets').click();
  await expect(page.getByText('Прежние файлы возвращены')).toBeVisible();
  await expect(page.getByText('Проверьте наборы правил')).toBeVisible();
  // Кнопка вернулась: попробовать ещё раз можно, ничего не перезагружая.
  await expect(page.locator('#zarap-refresh-rulesets')).toBeEnabled();
});

test('refreshing goes after the lists the router has, not the ones on the page', async ({ page }) => {
  await withActiveSource(page);
  await openZarap(page);

  await page.locator('#zarap-ruleset-url').fill('https://example.org/blocked.dat');
  await page.locator('#zarap-add-ruleset').click();
  await expect(page.locator('[data-field="ruleset-refresh-pending"]'))
    .toContainText('обновится то, что уже применено');

});

test('refresh is disabled without saved sources', async ({ page }) => {
  await page.addInitScript(() => { window.__statusOverride = { rulesets: [] }; });
  await openZarap(page);
  await expect(page.locator('#zarap-refresh-rulesets')).toBeDisabled();
});

test('adds a rule and picks its devices without touching the router', async ({ page }) => {
  await openZarap(page);

  await page.getByRole('button', { name: 'Добавить правило' }).click();
  await expect(page.locator('#zarap-rules-body tr')).toHaveCount(3);

  const added = page.locator('#zarap-rules-body tr[data-rule="2"]');
  await expect(added).toContainText('устройства не выбраны');
  await added.getByRole('button', { name: 'Устройства…' }).click();

  // The phone is unguarded before this and has no address field.
  await expect(page.locator('tr[data-mac="02:AA:BB:CC:DD:EE"] input[data-field="ip"]')).toHaveCount(0);
  await page.locator('#zarap-picker input[data-mac="10:20:30:40:50:60"]').check();
  await page.getByRole('button', { name: 'Готово' }).click();

  await expect(added).toContainText('10:20:30:40:50:60');
  // Nothing reaches the router until the configuration is applied.
  const calls = await page.evaluate(() => window.__rpcCalls);
  expect(calls.some(call => call.method === 'apply')).toBe(false);
});

test('a device added to a rule immediately gets an address field', async ({ page }) => {
  await openZarap(page);
  const phone = page.locator('tr[data-mac="02:AA:BB:CC:DD:EE"]');
  await expect(phone.locator('input[data-field="ip"]')).toHaveCount(0);

  await page.getByRole('button', { name: 'Добавить правило' }).click();
  await page.locator('#zarap-rules-body tr[data-rule="2"]')
    .getByRole('button', { name: 'Устройства…' }).click();
  // A private MAC cannot be pinned by a lease, so it is refused here rather
  // than after an apply.
  await expect(page.locator('#zarap-picker input[data-mac="02:AA:BB:CC:DD:EE"]')).toBeDisabled();
  await page.getByRole('button', { name: 'Отмена' }).click();

  // A device that can be pinned gets the field as soon as a rule names it.
  await page.locator('#zarap-rules-body tr[data-rule="2"]')
    .getByRole('button', { name: 'Устройства…' }).click();
  await page.locator('#zarap-picker input[data-mac="AA:BB:CC:DD:EE:FF"]').check();
  await page.getByRole('button', { name: 'Готово' }).click();
  await expect(page.locator('tr[data-mac="AA:BB:CC:DD:EE:FF"] input[data-field="ip"]')).toHaveCount(1);
});

test('names a device while picking it for a rule', async ({ page }) => {
  await openZarap(page);

  await page.getByRole('button', { name: 'Добавить правило' }).click();
  await page.locator('#zarap-rules-body tr[data-rule="2"]')
    .getByRole('button', { name: 'Устройства…' }).click();

  const row = page.locator('#zarap-picker tr')
    .filter({ has: page.locator('input[data-mac="AA:BB:CC:DD:EE:FF"]') });
  // The name lives in the lease, and only a device a rule names has one.
  await expect(row.locator('input[data-field="name"]')).toBeDisabled();
  await page.locator('#zarap-picker input[data-mac="AA:BB:CC:DD:EE:FF"]').check();
  await expect(row.locator('input[data-field="name"]')).toBeEnabled();
  await row.locator('input[data-field="name"]').fill('realme');
  await page.getByRole('button', { name: 'Готово' }).click();

  // One device, one name: the table shows what was typed in the picker.
  const named = page.locator('tr[data-mac="AA:BB:CC:DD:EE:FF"]');
  await expect(named.locator('input[data-field="name"]')).toHaveValue('realme');
  await named.locator('input[data-field="ip"]').fill('192.168.1.81');

  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  const calls = await page.evaluate(() => window.__rpcCalls);
  const apply = applyArgs(calls.find(call => call.method === 'apply'));
  expect(apply.clients).toContainEqual({
    mac: 'AA:BB:CC:DD:EE:FF', name: 'realme', ip: '192.168.1.81'
  });
});

test('a device with no lease is offered a free address when a rule names it', async ({ page }) => {
  await openZarap(page);

  // Nothing to show and nothing to edit until a rule names it.
  const phone = page.locator('tr[data-mac="FC:D2:02:D3:28:63"]');
  await expect(phone.locator('input[data-field="ip"]')).toHaveCount(0);

  await page.getByRole('button', { name: 'Добавить правило' }).click();
  await page.locator('#zarap-rules-body tr[data-rule="2"]')
    .getByRole('button', { name: 'Устройства…' }).click();
  await page.locator('#zarap-picker input[data-mac="FC:D2:02:D3:28:63"]').check();
  await page.getByRole('button', { name: 'Готово' }).click();

  // The field is answerable straight away rather than an empty box that only
  // fails on apply.
  await expect(phone.locator('input[data-field="ip"]')).toHaveValue('192.168.1.90');

  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  const calls = await page.evaluate(() => window.__rpcCalls);
  const apply = applyArgs(calls.find(call => call.method === 'apply'));
  expect(apply.clients).toContainEqual({
    mac: 'FC:D2:02:D3:28:63', name: '', ip: '192.168.1.90'
  });
});

test('refuses to send a rule whose device has no address', async ({ page }) => {
  await openZarap(page);

  await page.getByRole('button', { name: 'Добавить правило' }).click();
  await page.locator('#zarap-rules-body tr[data-rule="2"]')
    .getByRole('button', { name: 'Устройства…' }).click();
  // A MAC typed by hand is on no lease and has no suggestion behind it.
  await page.getByPlaceholder('00:11:22:33:44:55').fill('10:34:56:78:9a:bc');
  await page.getByRole('dialog').getByRole('button', { name: 'Добавить', exact: true }).click();
  await page.getByRole('button', { name: 'Готово' }).click();

  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  // The router can only name the MAC in its refusal, and only after a round
  // trip; the page says which device and puts the cursor in the field.
  await expect(page.getByText(/10:34:56:78:9A:BC нужен статический IPv4-адрес/)).toBeVisible();
  await expect(page.locator('tr[data-mac="10:34:56:78:9A:BC"] input[data-field="ip"]')).toBeFocused();

  const calls = await page.evaluate(() => window.__rpcCalls);
  expect(calls.some(call => call.method === 'apply')).toBe(false);
});

test('a MAC typed by hand gets a row to carry its address', async ({ page }) => {
  await openZarap(page);

  await page.getByRole('button', { name: 'Добавить правило' }).click();
  await page.locator('#zarap-rules-body tr[data-rule="2"]')
    .getByRole('button', { name: 'Устройства…' }).click();

  await page.getByPlaceholder('00:11:22:33:44:55').fill('10:34:56:78:9a:bc');
  await page.getByRole('dialog').getByRole('button', { name: 'Добавить', exact: true }).click();
  const row = page.locator('#zarap-picker tr')
    .filter({ has: page.locator('input[data-mac="10:34:56:78:9A:BC"]') });
  await row.locator('input[data-field="name"]').fill('Кладовка');
  await page.getByRole('button', { name: 'Готово' }).click();

  // Without a row there is nowhere to enter the address the apply demands.
  const added = page.locator('tr[data-mac="10:34:56:78:9A:BC"]');
  await expect(added.locator('input[data-field="name"]')).toHaveValue('Кладовка');
  await added.locator('input[data-field="ip"]').fill('192.168.1.99');

  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  const calls = await page.evaluate(() => window.__rpcCalls);
  const apply = applyArgs(calls.find(call => call.method === 'apply'));
  expect(apply.clients).toContainEqual({
    mac: '10:34:56:78:9A:BC', name: 'Кладовка', ip: '192.168.1.99'
  });
});

test('reorders rules and applies them in the shown order', async ({ page }) => {
  await openZarap(page);

  const first = page.locator('#zarap-rules-body tr[data-rule="0"]');
  await first.getByRole('button', { name: '↓' }).click();

  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  await expect(page.getByText('Конфигурация применена')).toBeVisible();

  const calls = await page.evaluate(() => window.__rpcCalls);
  const apply = applyArgs(calls.find(call => call.method === 'apply'));
  expect(apply.rules).toEqual([
    { clients: ['10:20:30:40:50:60'], domains: [], rule_sets: [], ip_cidr: [], ports: [], network: '', target: 'block' },
    { clients: ['00:11:22:33:44:55'], domains: [], rule_sets: [], ip_cidr: [], ports: [], network: '', target: 'out_1' }
  ]);
});

test('refuses to delete a connection a rule still points at', async ({ page }) => {
  await openZarap(page);

  const used = page.locator('#zarap-outbounds-body tr[data-tag="out_1"]');
  const spare = page.locator('#zarap-outbounds-body tr[data-tag="out_2"]');
  const usedButton = used.getByRole('button', { name: 'Удалить' });
  await expect(usedButton).toBeDisabled();
  // The refusal has to name the reference, or there is nothing to act on.
  await expect(usedButton).toHaveAttribute('title', /правило 1/);

  await spare.getByRole('button', { name: 'Удалить' }).click();
  await expect(page.locator('#zarap-outbounds-body tr')).toHaveCount(1);

  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  const calls = await page.evaluate(() => window.__rpcCalls);
  const apply = applyArgs(calls.find(call => call.method === 'apply'));
  expect(apply.outbounds).toEqual([{ tag: 'out_1', label: 'Нидерланды', link: savedLink('out_1') }]);
});

test('a connection stops being deletable once the remainder points at it', async ({ page }) => {
  await openZarap(page);

  const spare = page.locator('#zarap-outbounds-body tr[data-tag="out_2"]');
  await expect(spare.getByRole('button', { name: 'Удалить' })).toBeEnabled();

  await page.locator('#zarap-final select').selectOption('out_2');
  await expect(spare.getByRole('button', { name: 'Удалить' })).toBeDisabled();
  await expect(spare.getByRole('button', { name: 'Удалить' }))
    .toHaveAttribute('title', /остальной трафик/);
  // Routing everyone through a proxy guards nobody; the page has to say so.
  await expect(page.locator('#zarap-final'))
    .toContainText('kill switch от этого ни у кого не появляется');
});

test('blocking the remainder is confirmed and can be backed out of', async ({ page }) => {
  await openZarap(page);

  await page.locator('#zarap-final select').selectOption('block');
  await expect(page.locator('#modal')).toContainText('Без интернета останется весь дом');
  await page.locator('#modal').getByRole('button', { name: 'Отмена' }).click();
  await expect(page.locator('#zarap-final select')).toHaveValue('direct');

  await page.locator('#zarap-final select').selectOption('block');
  await page.locator('#modal').getByRole('button', { name: 'Заблокировать' }).click();
  await expect(page.locator('#zarap-final select')).toHaveValue('block');

  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  const calls = await page.evaluate(() => window.__rpcCalls);
  expect(applyArgs(calls.find(call => call.method === 'apply')).final).toBe('block');
});

test('deleting a rule warns what the device loses', async ({ page }) => {
  await openZarap(page);

  await page.locator('#zarap-rules-body tr[data-rule="0"]')
    .getByRole('button', { name: 'Удалить' }).click();
  const dialog = page.locator('#modal');
  await expect(dialog).toContainText('получат прямой выход в интернет и лишатся закреплённого адреса');
  await expect(dialog).toContainText('Телевизор (00:11:22:33:44:55)');

  await page.locator('#modal').getByRole('button', { name: 'Удалить' }).click();
  await expect(page.locator('#zarap-rules-body tr')).toHaveCount(1);
  // The television is no longer guarded, so its lease is no longer editable.
  await expect(page.locator('tr[data-mac="00:11:22:33:44:55"] input[data-field="ip"]')).toHaveCount(0);
});

test('searches, combines and removes categories across sources without changing other rules', async ({ page }) => {
  await openZarap(page);
  await expect(page.locator('#zarap-ruleset-category')).toHaveCount(0);
  await page.locator('[data-preset="geosite"]').click();
  await expect(page.locator('tr[data-ruleset="rs_2"]')).toContainText('категорий: 4');
  await page.locator('[data-preset="geosite"]').click();
  await expect(page.locator('#notifications .error')).toContainText('уже добавлен');
  await page.locator('[data-preset="geoip"]').click();
  await expect(page.locator('tr[data-ruleset="rs_3"]')).toContainText('категорий: 2');
  const first = page.locator('#zarap-rules-body tr[data-rule="1"]');
  const second = page.locator('#zarap-rules-body tr[data-rule="0"]');
  const source = page.locator('[data-source="rs_2"]');
  const search = source.locator('input[type="search"]');
  const save = page.locator('[data-action="save-destination"]');
  await first.getByRole('button', { name: 'Куда…' }).click();
  await search.fill('ooG');
  await expect(source.locator('input[type="checkbox"]')).toHaveCount(2);
  await source.locator('[value="google"]').check();
  await search.fill('tube');
  await source.locator('[value="youtube"]').check();
  await search.fill('ai');
  await source.locator('[value="openai"]').check();
  await source.getByRole('button', { name: 'Убрать google', exact: true }).click();
  await page.locator('[data-source="rs_3"] [value="telegram"]').check();
  await save.click();
  await expect(first).toContainText('V2Fly GeoSite [youtube]');
  await expect(first).toContainText('Xray GeoIP Lite [telegram]');
  await expect(page.locator('tr[data-ruleset="rs_2"] [data-action="remove-ruleset"]')).toBeDisabled();
  await first.getByRole('button', { name: 'Куда…' }).click();
  await source.getByRole('button', { name: 'Убрать youtube' }).click();
  await page.getByRole('button', { name: 'Отмена', exact: true }).click();
  await second.getByRole('button', { name: 'Куда…' }).click();
  await source.locator('[value="google"]').check();
  await save.click();
  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  const calls = await page.evaluate(() => window.__rpcCalls);
  expect(calls.filter(c => c.method === 'inspect_ruleset').map(c => c.args.slice(0, 2))).toEqual([
    ['https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat', 'geosite'],
    ['https://github.com/XTLS/Xray-rules-dat/releases/latest/download/geoip-lite.dat', 'geoip']
  ]);
  const applied = applyArgs(calls.find(c => c.method === 'apply'));
  expect(applied.rules[1].rule_sets).toEqual(['rs_2:youtube', 'rs_2:openai', 'rs_3:telegram']);
  expect(applied.rules[0].rule_sets).toEqual(['rs_2:google']);
  expect(applied.rulesets).toHaveLength(3);
  for (const item of applied.rulesets)
    expect(Object.keys(item).sort()).toEqual(['kind', 'label', 'tag', 'url']);
});

test('adding GeoIP Lite preserves an existing V2Fly source and its country rule', async ({ page }) => {
  const saved = { tag: 'rs_1', label: 'V2Fly GeoIP', kind: 'geoip',
    url: 'https://github.com/v2fly/geoip/releases/latest/download/geoip.dat' };
  await page.addInitScript(source => {
    window.__statusOverride = {
      rulesets: [{ ...source, categories: ['us'], size: 1024, in_use: true }],
      rules: [{ rule_sets: ['rs_1:us'], target: 'out_1' }]
    };
  }, saved);
  await openZarap(page);
  await page.getByRole('button', { name: '+ Xray GeoIP Lite' }).click();
  await expect(page.locator('tr[data-ruleset="rs_2"]')).toContainText('Xray GeoIP Lite');
  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  const applied = applyArgs(await page.evaluate(() => window.__rpcCalls.find(c => c.method === 'apply')));
  expect(applied.rulesets).toEqual([saved, {
    tag: 'rs_2', label: 'Xray GeoIP Lite', kind: 'geoip',
    url: 'https://github.com/XTLS/Xray-rules-dat/releases/latest/download/geoip-lite.dat'
  }]);
  expect(applied.rules[0].rule_sets).toEqual(['rs_1:us']);
});

test('failed preview is retryable and does not create an empty source', async ({ page }) => {
  await openZarap(page);
  await page.evaluate(() => { window.__mockState.inspectError = true; });
  await page.locator('[data-preset="geosite"]').click();
  await expect(page.locator('#notifications .error')).toContainText('Ошибка загрузки');
  await expect(page.locator('tr[data-ruleset="rs_2"]')).toHaveCount(0);
  await page.evaluate(() => { window.__mockState.inspectError = false; });
  await page.locator('[data-preset="geosite"]').click();
  await expect(page.locator('tr[data-ruleset="rs_2"]')).toContainText('V2Fly GeoSite');
});

test('an unused source loads on demand while refresh waits for an applied rule', async ({ page }) => {
  await page.addInitScript(() => {
    window.__statusOverride = { rulesets: [
      { tag: 'rs_1', label: 'Список', url: 'https://example.test/blocked.dat', kind: 'geosite' }
    ], geodata_rollback: true };
  });
  await openZarap(page);
  await expect(page.getByText('В журнале Xray есть ошибка автообновления')).toBeVisible();
  await expect(page.locator('#zarap-refresh-rulesets')).toBeDisabled();
  await page.locator('#zarap-rules-body tr[data-rule="1"]').getByRole('button', { name: 'Куда…' }).click();
  await page.getByRole('button', { name: 'Загрузить категории' }).click();
  await page.locator('[data-source="rs_1"] [value="ru-blocked"]').check();
  await page.locator('[data-action="save-destination"]').click();
  await expect(page.locator('#zarap-rules-body tr[data-rule="1"]')).toContainText('Список [ru-blocked]');
  await expect(page.locator('#zarap-refresh-rulesets')).toBeDisabled();
});

test('category edits mark pending sources and keyboard selection keeps focus', async ({ page }) => {
  await withActiveSource(page);
  await openZarap(page);
  const pending = page.locator('[data-field="ruleset-refresh-pending"]');
  const rule = page.locator('#zarap-rules-body tr[data-rule="1"]');
  const open = rule.getByRole('button', { name: 'Куда…' });
  const box = page.locator('input[data-ruleset="rs_1"]');
  const save = page.locator('[data-action="save-destination"]');
  await expect(pending).toHaveCount(0);
  await open.click();
  await box.press('Space');
  await expect(box).toBeFocused();
  await expect(box).toBeChecked();
  await save.click();
  await expect(pending).toContainText('обновится то, что уже применено');
  await page.locator('#zarap-refresh-rulesets').click();
  await expect(pending).toBeVisible();
  await open.click();
  await page.getByRole('button', { name: 'Убрать category-ads-all' }).click();
  await expect(box).not.toBeChecked();
  await save.click();
  await expect(pending).toHaveCount(0);
});

test('flags missing GeoIP attributes, preserves malformed labels and clears stale rollback warning', async ({ page }) => {
  await page.addInitScript(() => {
    window.__statusOverride = {
      rulesets: [
        { tag: 'rs_1', label: 'Домены', kind: 'geosite', url: 'https://example.test/a', size: 12, categories: ['telegram'], in_use: true },
        { tag: 'rs_2', label: 'IP', kind: 'geoip', url: 'https://example.test/b', size: 12, categories: ['telegram'], in_use: true },
        { tag: 'rs_3', label: 'Новый', kind: 'geoip', url: 'https://example.test/c', size: 12, categories: null, count: 0 }
      ],
      rules: [{ rule_sets: ['rs_1:telegram@cn', 'rs_2:telegram@cn', 'rs_1:a:b'], target: 'block' }],
      geodata_rollback: true
    };
  });
  await openZarap(page);
  const warning = page.locator('#zarap-geodata-warning');
  await expect(warning).toBeVisible();
  await page.evaluate(() => { window.__statusOverride.geodata_rollback = false; });
  await page.locator('#zarap-refresh-rulesets').click();
  await expect(warning).toHaveCount(0);
  const rule = page.locator('#zarap-rules-body tr[data-rule="0"]');
  await expect(rule).toContainText('Домены [a:b]');
  await rule.getByRole('button', { name: 'Куда…' }).click();
  await expect(page.locator('[data-source="rs_1"] [aria-label="Убрать telegram@cn"]')).not.toContainText('нет в файле');
  await expect(page.locator('[data-source="rs_2"] [aria-label="Убрать telegram@cn"]')).toContainText('нет в файле');
});

async function transferFile(page) {
  await openMaintenance(page);
  const event = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Скачать JSON' }).click();
  const download = await event;
  expect(download.suggestedFilename()).toBe('zarap.json');
  const chunks = [];
  for await (const chunk of await download.createReadStream()) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

async function startImport(page) {
  await openMaintenance(page);
  await page.getByRole('button', { name: 'Импорт настроек' }).click();
  return page.getByRole('dialog');
}

test('JSON transfer preserves names and guards across LANs, including absent devices and disabled Zarap', async ({ page }) => {
  await page.addInitScript(() => {
    window.__statusOverride = {
      rules: [
        { clients: ['00:11:22:33:44:55', '10:20:30:40:50:60'], target: 'out_2',
          domains: ['.example.org'], ports: ['123:130'], network: 'udp',
          ip_cidr: ['192.0.2.0/24'], rule_sets: ['rs_1:category-ads-all'] },
        { clients: ['10:20:30:40:50:60'], target: 'block' },
        { clients: [], domains: ['example.test'], target: 'direct' }
      ], ruleset_interval: '', final: 'out_1'
    };
  });
  await openZarap(page);
  await page.locator('#zarap-bootstrap-dns').fill('udp://9.9.9.9');
  await page.locator('#zarap-tunnel-dns').fill('tcp://1.1.1.1');
  await page.locator('#zarap-full-tunnel-dns').fill('tls://9.9.9.9:853#dns.quad9.net');
  await page.locator('#zarap-resolve-all').check();
  await page.locator('tr[data-mac="00:11:22:33:44:55"] input[data-field="name"]').fill('Экран');
  const text = await transferFile(page);
  const { config } = JSON.parse(text);
  expect(config.full_tunnel_dns).toBe('tls://9.9.9.9:853#dns.quad9.net');
  expect(config.clients).toEqual([
    { mac: '00:11:22:33:44:55', name: 'Экран' }, { mac: '10:20:30:40:50:60', name: 'Планшет' }
  ]);
  expect(config.outbounds[1].link).toBe(savedLink('out_2'));
  expect(config.rulesets[0]).not.toHaveProperty('categories');
  expect(text).not.toContain('192.168.1.');
  expect(config).not.toHaveProperty('enabled');
  await page.evaluate(() => {
    window.__statusOverride = {
      enabled: false, devices: [{ mac: '00:11:22:33:44:55', name: 'Local', ip: '192.168.8.43' }],
      rules: [], outbounds: [], rulesets: [], ruleset_detour: 'direct'
    };
    document.querySelector('#zarap-enabled').checked = false;
    window.__mockState.suggested = '192.168.8.9';
  });
  const modal = await startImport(page);
  await modal.locator('input[type=file]').setInputFiles({
    name: 'zarap.json', mimeType: 'application/json', buffer: Buffer.from(text)
  });
  await modal.getByText('Предпросмотр', { exact: true }).click();
  await expect(modal).toContainText('Экран · 00:11:22:33:44:55 → 192.168.8.43');
  await expect(modal).toContainText('Планшет · 10:20:30:40:50:60 → 192.168.8.9');
  await modal.getByText('Загрузить в редактор').click();
  await expect(page.locator('#zarap-tab-setup')).toBeVisible();
  await expect(page.locator('#zarap-enabled')).not.toBeChecked();
  await expect(page.locator('tr[data-mac="10:20:30:40:50:60"]')).toContainText('kill switch после применения');
  expect(await page.evaluate(() => window.__rpcCalls.filter(c => !['status', 'updates', 'logs'].includes(c.method)))).toEqual([]);
  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  const apply = applyArgs(await page.evaluate(() => window.__rpcCalls.find(c => c.method === 'apply')));
  expect(apply).toEqual({ ...config, enabled: false, clients: [
    { ...config.clients[0], ip: '192.168.8.43' }, { ...config.clients[1], ip: '192.168.8.9' }
  ] });
});

test('old exports get protected DNS independently of the shared resolver', async ({ page }) => {
  await openZarap(page);
  await page.locator('#zarap-full-tunnel-dns').fill('tls://9.9.9.9:853#dns.quad9.net');
  const doc = JSON.parse(await transferFile(page));
  delete doc.config.full_tunnel_dns;
  doc.config.tunnel_dns = 'udp://192.0.2.1';
  const modal = await startImport(page);
  await modal.locator('textarea').fill(JSON.stringify(doc));
  await modal.getByText('Предпросмотр', { exact: true }).click();
  await modal.getByText('Загрузить в редактор').click();
  await expect(page.locator('#zarap-full-tunnel-dns')).toHaveValue('tls://1.1.1.1:853#one.one.one.one');
  await expect(page.locator('#zarap-tunnel-dns')).toHaveValue('udp://192.0.2.1');
});

test('clipboard matches JSON, requires confirmation for lost protection and preserves foreign reservations', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', { value: {
      writeText: async text => { window.copied = text; }, readText: async () => window.copied
    } });
  });
  await openZarap(page);
  const text = await transferFile(page);
  await page.getByRole('button', { name: 'Скопировать настройки' }).click();
  expect(await page.evaluate(() => window.copied)).toBe(text);
  await page.evaluate(() => {
    window.__statusOverride = {
      rules: [{ clients: ['FC:D2:02:D3:28:63'], target: 'block' }],
      devices: [
        { mac: '00:11:22:33:44:55', name: 'TV (Room №1)', ip: '10.0.0.55', foreign_lease: true },
        { mac: 'FC:D2:02:D3:28:63', name: 'Телефон', ip: '10.0.0.2' }
      ]
    };
  });
  const modal = await startImport(page);
  await modal.getByText('Вставить из буфера').click();
  await expect(modal.locator('textarea')).toHaveValue(text);
  await modal.getByText('Предпросмотр', { exact: true }).click();
  await expect(modal).toContainText('Телефон · FC:D2:02:D3:28:63');
  await expect(modal).toContainText('TV (Room №1) · 00:11:22:33:44:55 → 10.0.0.55');
  await expect(modal).toContainText('укажите IPv4 вручную');
  const load = modal.getByText('Загрузить в редактор');
  await expect(load).toBeDisabled();
  await modal.getByRole('checkbox').check();
  await load.click();
  const foreign = page.locator('tr[data-mac="00:11:22:33:44:55"]');
  await expect(foreign.locator('input[data-field="ip"]')).not.toBeEditable();
  await expect(foreign.locator('input[data-field="name"]')).not.toBeEditable();
  await expect(foreign).toContainText('заданы вне Zarap');
  await page.getByText('Устройства…', { exact: true }).first().click();
  const check = modal.locator('input[data-mac="00:11:22:33:44:55"]');
  await check.uncheck();
  await check.check();
  await expect(check.locator('xpath=ancestor::tr').locator('input[data-field="name"]')).not.toBeEditable();
  await modal.getByText('Отмена', { exact: true }).click();
  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  expect(await page.evaluate(() => window.__rpcCalls.some(c => c.method === 'apply'))).toBe(false);
  await page.locator('tr[data-mac="10:20:30:40:50:60"] input[data-field="ip"]').fill('10.0.0.9');
  await page.getByRole('button', { name: 'Сохранить и применить' }).click();
  const apply = applyArgs(await page.evaluate(() => window.__rpcCalls.find(c => c.method === 'apply')));
  expect(apply.clients).toEqual([
    { mac: '00:11:22:33:44:55', name: 'TV (Room №1)', ip: '10.0.0.55' },
    { mac: '10:20:30:40:50:60', name: 'Планшет', ip: '10.0.0.9' }
  ]);
});

test('rejects malformed, incomplete or inconsistent transfers before RPC and leaves editor intact on cancel', async ({ page }) => {
  await openZarap(page);
  const text = await transferFile(page);
  const modal = await startImport(page);
  const calls = await page.evaluate(() => window.__rpcCalls.length);
  for (const change of [
    doc => { doc.version++; },
    doc => { delete doc.config.rules[0].clients; },
    doc => { doc.config.rules[0].clients = []; doc.config.rules[0].domains = ['local.test']; },
    doc => { doc.config.clients.pop(); },
    doc => { doc.config.clients[0].mac = doc.config.rules[0].clients[0] = '02:22:33:44:55:66'; },
    doc => { doc.config.rules[0].target = 'out_99'; },
    doc => { doc.config.rules[0].rule_sets = ['rs_2:test']; },
    doc => { doc.config.clients[0].ip = '192.168.1.10'; },
    doc => { doc.config.outbounds[0].label = 'bad\nlabel'; },
    doc => { doc.config.rulesets[0].url = 'http://example.org/geo.dat'; },
    doc => { doc.config.rules[0].domains = ['Example.org', 'example.org']; },
    doc => { doc.config.rules[0].ports = ['443', '0443']; },
    doc => { doc.config.rules[0].ip_cidr = ['10.0.0.1', '10.0.0.1/32']; },
    doc => { doc.config.rules[0].rule_sets = ['rs_1:test', 'rs_1:test']; }
  ]) {
    const doc = JSON.parse(text);
    change(doc);
    await modal.locator('textarea').fill(JSON.stringify(doc));
    await modal.getByText('Предпросмотр', { exact: true }).click();
    await expect(modal.getByRole('alert')).not.toBeEmpty();
  }
  await modal.locator('textarea').fill('vless://secret');
  await modal.getByText('Предпросмотр', { exact: true }).click();
  await expect(modal.getByRole('alert')).toContainText('JSON');
  await expect(modal.getByRole('alert')).not.toContainText('secret');
  expect(await page.evaluate(() => window.__rpcCalls.length)).toBe(calls);
  const doc = JSON.parse(text);
  doc.config.clients[0].name = 'Изменено';
  await modal.locator('textarea').fill(JSON.stringify(doc));
  await modal.getByText('Предпросмотр', { exact: true }).click();
  await expect(modal).toContainText('Изменено');
  await modal.getByText('Отмена').click();
  expect(await transferFile(page)).toBe(text);
});

test('plain HTTP allows manual copy and paste without Clipboard API or automatic apply', async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', { value: undefined });
    document.execCommand = () => false;
  });
  await openZarap(page);
  const text = await transferFile(page);
  await page.getByText('Скопировать настройки').click();
  const modal = page.getByRole('dialog');
  await expect(modal.locator('textarea')).toHaveValue(text);
  await modal.getByText('Закрыть').click();
  await startImport(page);
  await expect(modal.getByText('Вставить из буфера')).toHaveCount(0);
  await modal.locator('textarea').fill(text);
  await modal.getByText('Предпросмотр', { exact: true }).click();
  await modal.getByText('Загрузить в редактор').click();
  expect(await transferFile(page)).toBe(text);
  expect(await page.evaluate(() => window.__rpcCalls.some(c => c.method === 'apply'))).toBe(false);
});

test('names with angle brackets remain literal text through import and export', async ({ page }) => {
  await openZarap(page);
  const doc = JSON.parse(await transferFile(page));
  doc.config.outbounds[0].label = 'VPN <img src=x>';
  doc.config.rulesets[0].label = 'Список <b>1</b>';
  doc.config.rules[0].rule_sets = ['rs_1:test'];
  doc.config.clients[0].name = 'TV <i>2</i>';
  const modal = await startImport(page);
  await modal.locator('textarea').fill(JSON.stringify(doc));
  await modal.getByText('Предпросмотр', { exact: true }).click();
  await expect(modal).toContainText('TV <i>2</i>');
  await modal.getByText('Загрузить в редактор').click();
  await expect(page.locator('#zarap-outbounds-body')).toContainText('VPN <img src=x>');
  await expect(page.locator('#zarap-rules-body')).toContainText('Список <b>1</b>');
  await expect(page.locator('#zarap-rules-body')).toContainText('TV <i>2</i>');
  await expect(page.locator('#app img, #app b, #app i')).toHaveCount(0);
  expect(JSON.parse(await transferFile(page))).toEqual(doc);
});

test('export calls out a pending VLESS link and an empty device list has no disabled warning', async ({ page }) => {
  await page.addInitScript(() => {
    window.__statusOverride = { enabled: false, rules: [{ clients: [], domains: ['example.org'], target: 'block' }] };
  });
  await openZarap(page);
  const link = page.locator('#zarap-link');
  await link.fill(validLink);
  await openMaintenance(page);
  await page.getByText('Скопировать настройки').click();
  await expect(page.getByText(/Ссылка вставлена/)).toBeVisible();
  await expect(link).toBeFocused();
  await link.fill('');
  const text = await transferFile(page);
  const modal = await startImport(page);
  await modal.locator('textarea').fill(text);
  await modal.getByText('Предпросмотр', { exact: true }).click();
  await expect(modal).toContainText('устройств с kill switch — 0');
  await expect(modal).not.toContainText('Zarap выключен');
});

test('LuCI renders logs, status and source URLs as literal text', async ({ page }) => {
  const marker = '<b data-marker="literal">текст</b>';
  await page.addInitScript(value => {
    window.__logsOverride = value;
    window.__statusOverride = {
      message: value,
      rulesets: [{ tag: 'rs_1', label: 'Test', kind: 'geosite', url: 'https://example.test/' + value }]
    };
  }, marker);
  await openZarap(page);
  await expect(page.locator('#app')).toContainText(marker);
  await expect(page.locator('#zarap-rulesets-body code')).toHaveText('https://example.test/' + marker);
  await openMaintenance(page);
  await expect(page.locator('#zarap-tab-maintenance pre')).toHaveText(marker);
  await expect(page.locator('[data-marker]')).toHaveCount(0);
});
