(function () {
  const csrf = document.querySelector('meta[name=csrf]').content;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  // Mobile menu
  const burger = $('#burger'), side = $('#sidebar');
  burger.addEventListener('click', () => {
    const open = side.classList.toggle('open');
    burger.setAttribute('aria-expanded', open);
  });

  // Copy link buttons
  $$('[data-copy-from]').forEach(btn => btn.addEventListener('click', async () => {
    const input = document.getElementById(btn.dataset.copyFrom);
    try { await navigator.clipboard.writeText(input.value); }
    catch (e) { input.select(); document.execCommand('copy'); }
    const old = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => (btn.textContent = old), 1400);
  }));

  // Favorites
  $$('.fav').forEach(btn => btn.addEventListener('click', async () => {
    const r = await fetch('/fav/' + btn.dataset.id, { method: 'POST', headers: { 'X-CSRF': csrf } });
    if (!r.ok) return;
    const { on } = await r.json();
    btn.classList.toggle('on', on);
    btn.setAttribute('aria-pressed', on);
  }));

  // Select files for ZIP
  const sels = $$('.sel'), zipSel = $('#zipSel'), selAll = $('#selAll');
  const refresh = () => {
    const n = sels.filter(s => s.checked).length;
    if ($('#selCount')) $('#selCount').textContent = n;
    if (zipSel) zipSel.disabled = n === 0;
    if (selAll) selAll.checked = n > 0 && n === sels.length;
  };
  sels.forEach(s => s.addEventListener('change', refresh));
  if (selAll) selAll.addEventListener('change', () => { sels.forEach(s => (s.checked = selAll.checked)); refresh(); });

  // Share dialog
  const dlg = $('#shareDialog');
  if (dlg) {
    const form = $('#shareForm'), enabled = $('#shEnabled'), opts = $('#shOptions');
    const sync = () => { opts.hidden = !enabled.checked; };
    enabled.addEventListener('change', sync);
    $$('.js-share').forEach(btn => btn.addEventListener('click', () => {
      const d = btn.dataset;
      form.action = '/share/' + d.id;
      form.reset();
      $('#shTitle').value = d.title;
      enabled.checked = d.enabled === '1';
      $('#shListed').checked = d.listed === '1';
      $('#shUrl').value = d.url;
      $('#shQr').src = '/qr/' + d.token + '.svg';
      $('#shClearWrap').hidden = d.haspw !== '1';
      $('#shExpiry').textContent = d.expires ? 'Currently expires on ' + d.expires + '.' : 'This link does not expire.';
      sync();
      dlg.showModal();
    }));
    dlg.addEventListener('click', e => { if (e.target === dlg || e.target.dataset.close !== undefined) dlg.close(); });
  }

  // Upload: drag and drop, one request per file so each has its own progress bar
  const dz = $('#dropzone');
  if (dz) {
    const input = $('#fileInput'), queue = $('#queue'), done = $('#done');
    const CHUNK = 8 * 1024 * 1024;
    const fmt = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB'
      : n < 1073741824 ? (n / 1048576).toFixed(1) + ' MB' : (n / 1073741824).toFixed(1) + ' GB';

    const send = file => {
      const row = document.createElement('div');
      row.className = 'q-item';
      row.innerHTML = '<div class="q-top"><span class="q-name"></span><span class="muted small q-meta"></span></div>' +
        '<div class="bar"><i></i></div><div class="q-msg">Uploading</div>';
      $('.q-name', row).textContent = file.name;
      const ext = file.name.includes('.') ? file.name.split('.').pop().toUpperCase() : 'FILE';
      $('.q-meta', row).textContent = ext + ', ' + fmt(file.size);
      queue.prepend(row);

      if (file.size === 0) { finish(false, 'Empty files cannot be uploaded.'); return; }
      const uid = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');
      let offset = 0, retries = 0;

      function finish(ok, msg) {
        row.classList.add(ok ? 'done' : 'fail');
        $('.q-msg', row).textContent = msg;
        if (ok) $('.bar i', row).style.width = '100%';
        done.hidden = false;
      }
      function sendChunk() {
        const end = Math.min(offset + CHUNK, file.size);
        const fd = new FormData();
        fd.append('upload_id', uid);
        fd.append('offset', offset);
        fd.append('total', file.size);
        fd.append('name', file.name);
        fd.append('chunk', file.slice(offset, end), 'chunk');
        const xhr = new XMLHttpRequest();
        xhr.open('POST', '/upload');
        xhr.setRequestHeader('X-CSRF', csrf);
        xhr.upload.onprogress = e => {
          if (e.lengthComputable) {
            const pct = (offset + e.loaded) / file.size * 100;
            $('.bar i', row).style.width = Math.min(pct, 100) + '%';
            $('.q-msg', row).textContent = 'Uploading ' + Math.floor(Math.min(pct, 100)) + '%';
          }
        };
        const retry = () => {
          if (++retries > 5) return finish(false, 'The connection kept failing. Check your network and upload this file again.');
          $('.q-msg', row).textContent = 'Connection problem. Retrying';
          setTimeout(sendChunk, 1500 * retries);
        };
        xhr.onload = () => {
          let r = {};
          try { r = JSON.parse(xhr.responseText); } catch (e) {}
          if (xhr.status === 409 && typeof r.received === 'number') { offset = r.received; return retry(); }
          if (xhr.status >= 500 || xhr.status === 0) return retry();
          if (!r.ok) return finish(false, r.error || 'Upload failed. Try again.');
          if (r.done) return finish(true, 'Uploaded');
          offset = end; retries = 0; sendChunk();
        };
        xhr.onerror = retry;
        xhr.send(fd);
      }
      sendChunk();
    };
    const add = files => [...files].forEach(send);

    $('#pick').addEventListener('click', () => input.click());
    input.addEventListener('change', () => { add(input.files); input.value = ''; });
    ['dragenter', 'dragover'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add('over'); }));
    ['dragleave', 'drop'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove('over'); }));
    dz.addEventListener('drop', e => add(e.dataTransfer.files));
  }
})();
