const requestStatus = {pending:'Đang chờ', approved:'Đồng ý', reviewed:'Đã trả lời', rejected:'Từ chối'};
const duration = seconds => seconds === null ? 'Không giới hạn' :
  Math.floor(seconds / 60) + ' phút ' + seconds % 60 + ' giây';
const commands = {lock_now:'Khóa ngay', unlock:'Bỏ khóa của OpenGuard Kids', add_15_minutes:'Cộng 15 phút'};
const commandStatus = {pending:'Đang chờ', delivered:'Đã gửi', applied:'Đã áp dụng', failed:'Không áp dụng được', expired:'Hết hạn'};
const empty = 'Chưa có dữ liệu.';
let childScope = null;
let reportSequence = 0;
let childRequestState = new Map();

function list(container, values, describe) {
  $(container).replaceChildren(...(values.length ? values.map(row => node('li', describe(row))) : [node('li', empty)]));
}

function chart(container, rows, field) {
  const peak = Math.max(1, ...rows.map(row => row.used_sec));
  const items = rows.map(row => {
    const line = node('li'), bar = node('meter');
    bar.min = 0;
    bar.max = peak;
    bar.value = row.used_sec;
    bar.setAttribute('aria-label', row[field] + ' · ' + duration(row.used_sec));
    line.append(node('span', row[field].slice(5)), bar, node('span', duration(row.used_sec)));
    return line;
  });
  $(container).replaceChildren(...items);
}

function renderReport(data, childMode) {
  const day = data.today;
  $('reportNumbers').replaceChildren(...[
    ['Đã dùng hôm nay', duration(day.used_sec)],
    ['Còn lại', duration(day.remaining_sec)],
    ['Giờ thưởng', duration(day.reward_sec)],
    ['Lượt chặn ứng dụng', day.blocked_apps],
    ['Lượt chặn website', day.blocked_domains],
  ].map(([name, value]) => {
    const box = node('div');
    box.append(node('dt', name), node('dd', value));
    return box;
  }));
  $('reportZone').textContent = 'Múi giờ hồ sơ ' + data.timezone +
    (data.pause_until ? ' · Đang tạm dừng giới hạn' : '');
  $('week').value = data.week;
  $('week').max = data.today.day;
  if (!childMode) $('downloadCsv').href = '/api/v1/reports/' + $('child').value + '/weekly.csv?week=' + data.week;
  $('weekBlockCounts').textContent = 'Trong tuần đã chọn · ' +
    data.days.reduce((sum, row) => sum + row.blocked_apps, 0) + ' lượt chặn ứng dụng · ' +
    data.days.reduce((sum, row) => sum + row.blocked_domains, 0) + ' lượt chặn website';
  chart('dailyChart', data.days, 'day');
  chart('weeklyChart', data.weeks, 'week');
  $('appRankingTitle').textContent = childMode ? 'Ứng dụng em dùng nhiều hôm nay' : '10 ứng dụng dùng nhiều trong tuần';
  list('appRanking', childMode ? data.today_apps : data.top_apps, row => row.name + ' · ' + duration(row.seconds));
  list('domainRanking', data.top_domains, row => row.name + ' · ' + row.queries + ' lượt');
  list('webCategories', data.today_categories, row => row.name + ' · ' + row.queries + ' lượt hỏi địa chỉ');
  list('recentBlocks', data.recent_blocks, row => row.subject + ' · ' +
    (row.type === 'blocked_app' ? 'Giới hạn ứng dụng đang áp dụng.' : 'Giới hạn website đang áp dụng.'));
  if (!childMode) renderDevices(data.devices, data.policy_version, data.timezone);
}

function renderDevices(devices, version, zone) {
  const rows = devices.map((device, index) => {
    const box = node('div');
    box.className = 'task';
    box.append(node('strong', 'Thiết bị ' + (index + 1) + ' · ' + device.id.slice(0, 8)),
      node('p', (device.status === 'revoked' ? 'Đã gỡ ghép đôi' : device.online ? 'Online' : 'Offline') +
        ' · Phiên bản ' + device.applied_version + '/' + version +
        (device.last_heartbeat ? ' · ' + new Date(device.last_heartbeat * 1000).toLocaleString('vi-VN', {timeZone:zone}) : '')));
    if (device.status !== 'active') return box;
    if (device.applied_version < version || device.queued_events || !device.online) {
      box.append(node('p', 'Thiết bị chưa đồng bộ đầy đủ.'));
    }
    if (device.agent_state === 'fail_open' || device.agent_state === 'waiting_tray') {
      box.append(node('p', 'Giới hạn chưa được áp dụng trên thiết bị.'));
    }
    const result = node('p');
    result.setAttribute('role', 'status');
    for (const [kind, label] of Object.entries(commands)) box.append(button(label, async () => {
      const key = device.id + '/' + kind;
      const body = {device_id:device.id, kind, ttl_seconds:60};
      const row = (await api('/commands', 'POST', {...body, operation_id:operation(key, body)})).data;
      pending.delete(key);
      result.textContent = label + ' · ' + commandStatus[row.status];
      await watchCommand(row, label, result);
    }));
    box.append(button('Gỡ ghép đôi', async () => {
      const capability = await reauth('device-revoke');
      await api('/devices/' + device.id, 'DELETE', capability);
      await load();
    }), result);
    return box;
  });
  $('deviceStatus').replaceChildren(...(rows.length ? rows : [node('p', 'Chưa ghép đôi thiết bị.')]));
}

async function watchCommand(command, label, target) {
  for (let attempt = 0; attempt < 25 && target.isConnected; attempt++) {
    if (!['pending','delivered'].includes(command.status)) return;
    await new Promise(resolve => setTimeout(resolve, 2500));
    if (!target.isConnected) return;
    command = (await api('/commands/' + command.id)).data;
    target.textContent = label + ' · ' + commandStatus[command.status];
  }
}

async function loadReport(week) {
  const id = childScope || $('child').value;
  if (!id) return;
  const sequence = ++reportSequence;
  const {data} = await api('/reports/' + id + (week ? '?week=' + encodeURIComponent(week) : ''));
  if (sequence === reportSequence && id === (childScope || $('child').value)) renderReport(data, !!childScope);
}

function ruleSummary(payload) {
  const labels = ['Thứ Hai','Thứ Ba','Thứ Tư','Thứ Năm','Thứ Sáu','Thứ Bảy','Chủ nhật'];
  const slots = payload.schedule.days.map((day, i) => {
    const periods = [];
    const clock = slot => String(Math.floor(slot / 2)).padStart(2,'0') + (slot % 2 ? ':30' : ':00');
    let start = null;
    for (let slot = 0; slot <= day.length; slot++) {
      if (day[slot] && start === null) start = slot;
      if (!day[slot] && start !== null) {
        periods.push(clock(start) + '–' + clock(slot));
        start = null;
      }
    }
    return labels[i] + ' · ' + (periods.join(', ') || 'Ngày nghỉ dùng máy');
  });
  const blocks = [...payload.application_rules.filter(x => x.action === 'block').map(x => x.name),
    ...payload.domain_rules.filter(x => x.action === 'block').map(x => x.domain)];
  return ['Ngày thường · ' + duration(payload.quota.weekday_sec),
    'Cuối tuần · ' + duration(payload.quota.weekend_sec), ...slots,
    ...blocks.map(name => 'Quy tắc của phụ huynh chặn ' + name + '.')];
}

async function showAudit(id, childMode) {
  const {data} = await api('/audit?child_id=' + id);
  if (id !== (childScope || $('child').value)) return;
  const rows = data.items.filter(row => row.action !== 'policy.applied');
  const names = {'policy.updated':'Phụ huynh thay đổi quy tắc','child.created':'Tạo hồ sơ',
    'child.updated':'Sửa hồ sơ','device.enrolled':'Ghép đôi thiết bị','device.revoked':'Gỡ ghép đôi',
    'device.uninstall_authorized':'Xác thực gỡ cài đặt','agent.command_created':'Gửi lệnh',
    'agent.command_result':'Thiết bị trả kết quả','agent.request_created':'Gửi yêu cầu',
    'agent.request_reviewed':'Phản hồi yêu cầu','agent.clock_tamper':'Cảnh báo chỉnh đồng hồ',
    'agent.elapsed_gap':'Thiết bị mất mốc thời gian','quota.pause':'Tạm dừng giới hạn 2 giờ',
    'quota.pause_cancelled':'Áp dụng lại giới hạn','quota.offline_reserved':'Giữ thời gian dùng khi mất mạng',
    'quota.task_created':'Giao nhiệm vụ','quota.task_approved':'Duyệt nhiệm vụ và thưởng giờ',
    'quota.task_rejected':'Chưa duyệt nhiệm vụ','policy.applied':'Thiết bị đã áp dụng quy tắc'};
  $(childMode ? 'childAudit' : 'auditLog').replaceChildren(...(rows.length ? rows.map(row => {
    const box = node('details');
    const when = new Date(row.timestamp).toLocaleString('vi-VN', {timeZone:policy?.timezone || 'Asia/Ho_Chi_Minh'});
    box.append(node('summary', when + ' · ' + (names[row.action] || 'Cập nhật hồ sơ')));
    if (childMode) {
      for (const [label, change] of [['Trước khi đổi', row.old], ['Sau khi đổi', row.new]]) {
        if (!change?.version) continue;
        box.append(node('p', label + ' · Quy tắc ' + change.version));
        if (change.filters?.schedule) {
          const rules = node('ul');
          rules.append(...ruleSummary(change.filters).map(text => node('li', text)));
          box.append(rules);
        }
      }
    } else {
      box.append(node('p', 'Người thực hiện ' + row.actor + ' · IP ' + (row.source_ip || '—') + ' · Đối tượng ' + row.target),
        node('pre', 'Giá trị cũ\n' + JSON.stringify(row.old, null, 2) + '\nGiá trị mới\n' + JSON.stringify(row.new, null, 2)));
    }
    return box;
  }) : [node('p', empty)]));
}

async function loadChild() {
  const id = childScope;
  const [current, profile, requests] = await Promise.all([
    api('/policy/' + id), api('/children/' + id), api('/children/' + id + '/agent-requests')
  ]);
  policy = current.data.payload;
  $('childGreeting').textContent = 'Chào ' + profile.data.nickname + '!';
  list('childRules', ruleSummary(policy), value => value);
  list('childHistory', requests.data.items, row =>
    (row.domain ? 'Báo chặn nhầm ' + row.domain : 'Xin thêm giờ') + ' · ' +
    requestStatus[row.status] + (row.feedback ? ' · ' + row.feedback : ''));
  const updates = new Map(requests.data.items.map(row => [row.id, row.status]));
  if ([...updates].some(([id, status]) => childRequestState.get(id) === 'pending' && status !== 'pending')) {
    message('Em có câu trả lời mới từ phụ huynh.');
  }
  childRequestState = updates;
  await Promise.all([loadReport($('week').value), showAudit(id, true)]);
}

async function sendChildRequest(kind, domain) {
  const body = {kind, domain};
  const key = 'child-request/' + kind;
  await api('/children/' + childScope + '/agent-requests', 'POST', {...body, operation_id:operation(key, body)});
  pending.delete(key);
  await loadChild();
  message('Em đã gửi yêu cầu. Câu trả lời sẽ hiện ở đây.');
}

async function reauth(purpose) {
  const form = $('reauthForm'), dialog = $('reauthDialog');
  const confirmed = new Promise((resolve, reject) => {
    form.onsubmit = event => {
      event.preventDefault();
      const credentials = {purpose, password:$('confirmPassword').value};
      const otp = $('confirmOtp').value.trim();
      if (otp) credentials.otp = otp;
      dialog.close('ok');
      form.reset();
      resolve(credentials);
    };
    dialog.onclose = () => {
      form.reset();
      if (dialog.returnValue !== 'ok') reject(Error('Đã hủy thao tác.'));
    };
  });
  dialog.returnValue = '';
  dialog.showModal();
  return {reauth_token:(await api('/auth/reauth', 'POST', await confirmed)).data.reauth_token};
}

async function updateDeletionList() {
  const {data} = await api('/privacy/deletion');
  list('deletionJobs', data.items, job => {
    const pending = job.devices.filter(device => !device.acked_at).length;
    return new Date(job.requested_at * 1000).toLocaleString('vi-VN') + ' · ' +
      (pending ? 'Đã xóa trên máy chủ. Đang chờ ' + pending + ' thiết bị xác nhận xóa.' :
        'Đã xóa trên máy chủ và các thiết bị.') + ' · Mã ' + job.id.slice(0, 8);
  });
}

async function updateTotp() {
  const {data} = await api('/auth/totp/status');
  $('totpStatus').textContent = data.enabled ? 'Đang bảo vệ tài khoản bằng TOTP.' : 'TOTP chưa bật.';
  $('startTotp').hidden = data.enabled;
  $('stopTotp').hidden = !data.enabled;
}

$('moreTime').onclick = () => run(() => sendChildRequest('more_time', null));
$('falseBlock').onsubmit = event => {
  event.preventDefault();
  run(async () => {
    await sendChildRequest('blocked_by_mistake', $('reportedDomain').value.trim().toLowerCase().replace(/\.$/,''));
    event.target.reset();
  });
};
$('week').onchange = () => run(() => loadReport($('week').value));
$('closeReauth').onclick = () => $('reauthDialog').close();
$('deleteProfile').onclick = () => run(async () => {
  const child_id = $('child').value;
  if (!child_id || !confirm('Xóa hồ sơ, quy tắc, hoạt động và ghép đôi của trẻ? Không thể khôi phục.')) return;
  const capability = await reauth('data-delete');
  await api('/privacy/deletion', 'POST', {child_id, confirm:true, ...capability});
  await init();
  message('Dữ liệu trên máy chủ đã được xóa. Xem trạng thái từng thiết bị trong Quyền riêng tư.');
});
$('createProfile').onsubmit = event => {
  event.preventDefault();
  run(async () => {
    const nickname = $('newNickname').value.trim();
    const {data} = await api('/children', 'POST', {nickname}, {'Idempotency-Key':operation('create-profile', {nickname})});
    pending.delete('create-profile');
    event.target.reset();
    await init(data.id);
  });
};
$('pairForm').onsubmit = event => {
  event.preventDefault();
  run(async () => {
    const {data} = await api('/enroll/create', 'POST', {child_id:$('child').value, consent_version:'privacy-v1'});
    $('pairCode').textContent = 'Mã dùng một lần ' + data.code + ' · Hết hạn sau 10 phút.';
    event.target.reset();
  });
};
$('startTotp').onclick = () => run(async () => {
  const {data} = await api('/auth/totp/setup', 'POST', await reauth('totp-setup'));
  $('totpSecret').textContent = data.secret;
  $('totpQr').src = '/api/v1/auth/totp/qr';
  $('totpVerify').hidden = false;
});
$('totpVerify').onsubmit = event => {
  event.preventDefault();
  run(async () => {
    const {data} = await api('/auth/totp/verify', 'POST', {otp:$('verifyOtp').value.trim()});
    event.target.reset();
    $('totpVerify').hidden = true;
    $('totpQr').removeAttribute('src');
    $('totpSecret').textContent = '';
    $('recoveryPanel').hidden = false;
    list('recoveryList', data.recovery_codes, code => code);
    await updateTotp();
  });
};
$('stopTotp').onclick = () => run(async () => {
  await api('/auth/totp', 'DELETE', await reauth('totp-disable'));
  $('recoveryPanel').hidden = true;
  $('recoveryList').replaceChildren();
  await updateTotp();
});
$('clearRecovery').onclick = () => {
  $('recoveryPanel').hidden = true;
  $('recoveryList').replaceChildren();
};
$('startChildView').onclick = () => run(async () => {
  await api('/auth/child-session', 'POST', {child_id:$('child').value});
  location.reload();
});
$('childLogout').onclick = $('logout').onclick;
$('refreshPrivacy').onclick = () => run(updateDeletionList);
$('childRefresh').onclick = () => run(loadChild);
let childPolling = false;
setInterval(async () => {
  if (!childScope || document.hidden || childPolling) return;
  childPolling = true;
  try { await loadChild(); }
  catch { message('Chưa kết nối được máy chủ. Em có thể tải lại sau.'); }
  finally { childPolling = false; }
}, 20000);
