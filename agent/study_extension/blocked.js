'use strict';

const params = new URLSearchParams(location.search);
if (params.get('season') === 'christmas') document.documentElement.dataset.season = 'christmas';
if (params.get('kind') === 'site') {
  const site = params.get('site') || 'Trang này';
  document.title = 'OpenGuard Kids · Đã chặn';
  document.getElementById('title').textContent = `${site} đã bị phụ huynh chặn`;
  document.getElementById('detail').textContent =
    'Trang đang mở đã được đóng lại theo quy tắc mới. Nếu em cần trang này, hãy gửi yêu cầu cho phụ huynh trong khay OpenGuard Kids.';
  const reason = params.get('reason');
  if (reason) {
    const line = document.getElementById('reason');
    line.textContent = `Lý do: ${reason}`;
    line.hidden = false;
  }
}
