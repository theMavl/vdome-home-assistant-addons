const element = (id) => document.getElementById(id);
const mtsLabels = {
  ready: 'МТС ID подключён — вход активен',
  configured: 'Проверяем вход в МТС ID…',
  login_required: 'Требуется действие: войдите через МТС ID',
};
const pushLabels = {
  ready: 'FCM активно — входящие звонки принимаются',
  waiting_for_login: 'FCM ожидает входа в МТС ID', connecting: 'Подключаем FCM…',
  reconnecting: 'FCM временно отключено — переподключаемся',
  unavailable: 'Требуется действие: FCM недоступно',
  starting: 'Запускаем FCM…',
  configuration_required: 'Требуется действие: заполните параметры Firebase в «Конфигурации»',
  registration_required: 'Требуется действие: нажмите «Новая регистрация FCM»',
};
const mqttLabels = {
  connected: 'MQTT подключён. Сущности VDome доступны в Home Assistant',
  connecting: 'Подключаем MQTT', reconnecting: 'Восстанавливаем подключение MQTT',
  unavailable: 'MQTT недоступен. Web UI продолжает работать', starting: 'Запускаем MQTT',
};
const eventLabels = {
  push_status: 'Состояние FCM', push_registration_accepted: 'Регистрация push принята',
  push_registration_reused: 'Подключена сохранённая регистрация FCM',
  push_registration_requested: 'Запрошена новая регистрация FCM',
  push_registration_required: 'Требуется регистрация FCM',
  push_legacy_binding_adopted: 'Прежняя привязка FCM сохранена',
  wake_up: 'Входящий звонок', auto_open_skipped: 'Автооткрытие пропущено',
  auto_open_matched: 'Звонок подходит для автооткрытия', open_requested: 'Запрошено открытие',
  open_result: 'Результат открытия', auto_open_setting: 'Настройка автооткрытия',
  call_end_requested: 'Запрошено завершение звонка', call_end_result: 'Ответ на команду завершения',
  call_end_skipped: 'Завершение звонка пропущено',
  call_end_observed: 'Проверка звонка по журналу МТС', auto_hangup_setting: 'Настройка сброса звонка',
  mqtt_status: 'Состояние MQTT', mqtt_command_error: 'Ошибка команды MQTT',
};
const skipLabels = {
  receiver_not_ready: 'Получатель ещё не готов', auto_open_disabled: 'Автооткрытие выключено',
  panel_mismatch: 'Другая панель или ID панели отсутствует', duplicate_call: 'Повторный звонок',
  missing_or_stale_timestamp: 'Вызов устарел или отсутствует время вызова', unexpected_sender: 'Другой отправитель FCM',
  missing_session_id: 'В push отсутствует ID сессии звонка',
  call_not_found: 'Вызов с этим ID пока не найден', finished_at_missing: 'МТС ещё не указал время завершения',
  history_unavailable: 'Журнал МТС недоступен', session_changed: 'Сессия МТС изменилась',
};
let pending = false;

function setStatus(id, text, tone) {
  const status = element(id);
  status.textContent = text;
  status.className = `status ${tone}`;
}

async function request(path, method = 'GET', body) {
  const options = {method, cache: 'no-store'};
  if (body !== undefined) {
    options.headers = {'Content-Type': 'application/json'};
    options.body = JSON.stringify(body);
  }
  const result = await fetch(path, options);
  const data = await result.json().catch(() => ({}));
  if (!result.ok) throw new Error(data.error || `HTTP ${result.status}`);
  return data;
}

function render(state) {
  setStatus('mtsStatus', mtsLabels[state.mts] || state.mts,
    state.mts === 'ready' ? 'ok' : state.mts === 'configured' ? 'pending' : 'error');
  const pushText = (pushLabels[state.push] || state.push) +
    (state.auto_open.enabled && !state.auto_open.active ? '. Автооткрытие приостановлено.' : '.');
  const pushPending = ['waiting_for_login', 'connecting', 'reconnecting', 'starting'];
  setStatus('pushStatus', pushText,
    state.push === 'ready' ? 'ok' : pushPending.includes(state.push) ? 'pending' : 'error');
  const mqtt = state.mqtt || {status: 'unavailable', detail: 'Состояние MQTT неизвестно'};
  const mqttPending = ['connecting', 'reconnecting', 'starting'];
  setStatus('mqttStatus', `${mqttLabels[mqtt.status] || mqtt.status}. ${mqtt.detail || ''}`.trim(),
    mqtt.status === 'connected' ? 'ok' : mqttPending.includes(mqtt.status) ? 'pending' : 'error');
  element('registerFcm').disabled =
    state.push === 'configuration_required' || state.mts === 'login_required' || state.push_registering;
  element('lastWakeUp').textContent = state.last_wake_up ?
    `Последний звонок ${new Date(state.last_wake_up * 1000).toLocaleString()}` : 'Ожидаем первый звонок';
  const doors = state.choices.map((name, index) => new Option(name, index, false, index === state.choice));
  if (state.choice === null) doors.unshift(new Option('Выбери дверь', '', true, true));
  if (document.activeElement !== element('door')) element('door').replaceChildren(...doors);
  element('door').disabled = state.choices.length === 0;
  element('open').disabled = !state.door || state.mts === 'login_required';
  const autoMode = element('autoMode');
  autoMode.value = state.auto_open.mode;
  autoMode.disabled = !state.auto_open.ready && !state.auto_open.enabled;
  for (const option of autoMode.options) {
    option.disabled = option.value !== 'off' && !state.auto_open.ready && option.value !== autoMode.value;
  }
  element('autoUntil').hidden = state.auto_open.expires_at === null;
  element('autoUntil').textContent = state.auto_open.expires_at ?
    `До ${new Date(state.auto_open.expires_at * 1000).toLocaleString()}` : '';
  element('autoHangup').checked = state.auto_hangup;
  const events = state.events.map(event => {
    const row = document.createElement('li');
    const time = document.createElement('time');
    time.textContent = new Date(event.ts * 1000).toLocaleTimeString();
    const description = document.createElement('span');
    const statusLabels = event.kind === 'mqtt_status' ? mqttLabels : pushLabels;
    let detail = skipLabels[event.reason] || event.result || statusLabels[event.status] || event.reason;
    if (event.kind === 'call_end_observed' && event.result === 'finished') {
      detail = event.after_unwanted ?
        `Вызов завершён через ${event.seconds_since_unwanted} с после команды` :
        'Журнал показывает завершение вызова до команды';
    }
    description.textContent = (eventLabels[event.kind] || event.kind) + (detail ? ` · ${detail}` : '');
    row.append(time, description);
    return row;
  });
  element('events').replaceChildren(...events);
}

async function update() {
  if (!pending) {
    try {
      const state = await request('ui/status');
      if (!pending) render(state);
    } catch (error) {
      element('notice').textContent = error.message;
    }
  }
}

async function run(action) {
  if (pending) return;
  pending = true;
  element('notice').textContent = '';
  try {
    await action();
    render(await request('ui/status'));
  } catch (error) {
    element('notice').textContent = error.message;
    try { render(await request('ui/status')); } catch { /* Keep the original error visible. */ }
  } finally {
    pending = false;
  }
}

element('sessionForm').addEventListener('submit', event => {
  event.preventDefault();
  run(async () => {
    let response;
    try {
      response = JSON.parse(element('session').value);
    } catch {
      throw new Error('Вставь ответ МТС ID целиком в формате JSON.');
    }
    const pair = response?.keycloakTokenPair ?? response;
    await request('ui/session', 'POST', {
      accessToken: pair?.accessToken,
      refreshToken: pair?.refreshToken,
    });
    element('session').value = '';
    element('notice').textContent = 'Сессия сохранена.';
  });
});
element('door').addEventListener('change', event => run(async () => {
  if (event.target.value !== '') await request('ui/door', 'PUT', {index: Number(event.target.value)});
}));
element('open').addEventListener('click', () => run(async () => {
  await request('ui/open', 'POST', {});
  element('notice').textContent = 'МТС принял команду открытия.';
}));
element('autoMode').addEventListener('change', event => run(() =>
  request('ui/auto-open', 'PUT', {mode: event.target.value})
));
element('autoHangup').addEventListener('change', event => run(() =>
  request('ui/auto-hangup', 'PUT', {enabled: event.target.checked})
));
element('registerFcm').addEventListener('click', () => run(() =>
  request('ui/fcm/register', 'POST', {})
));

async function renderApiConfig() {
  const config = await request('ui/api-config');
  const secret = config.authorization ?
    `# secrets.yaml\nvdome_authorization: "${config.authorization}"\n\n` : '';
  const headers = config.authorization ?
    '    headers:\n      authorization: !secret vdome_authorization\n' : '';
  element('haConfig').value = `${secret}# configuration.yaml
rest_command:
  vdome_open:
    url: "${config.base_url}/api/v1/doors/entrance/open"
    method: post
${headers}    content_type: application/json
    payload: '{}'
  vdome_auto_open:
    url: "${config.base_url}/api/v1/doors/entrance/auto-open"
    method: put
${headers}    content_type: application/json
    payload: '{"mode": {{ mode | to_json }}}'
  vdome_auto_hangup:
    url: "${config.base_url}/api/v1/doors/entrance/auto-hangup"
    method: put
${headers}    content_type: application/json
    payload: '{"enabled": {{ enabled | bool | to_json }}}'`;
}

update();
renderApiConfig().catch(error => { element('notice').textContent = error.message; });
setInterval(update, 2500);
