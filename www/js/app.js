/* DZ Commerce PRO — Mobile PWA Offline Engine (localStorage + HMAC-SHA256) */
(function () {
  'use strict';

  var STORE_KEY = 'dz_commerce_mobile_db_v1';
  var HWID_KEY = 'dz_commerce_mobile_hwid';
  var LICENSE_SECRET = 'DZ-COMMERCE-PRO-CHANGE-THIS-SECRET-2026';

  function $(id) { return document.getElementById(id); }
  function esc(s) { return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); }
  function fmt(n) { return Number(n || 0).toLocaleString('en-US', { maximumFractionDigits: 0 }) + ' دج'; }
  function todayIso() { return new Date().toISOString().slice(0, 10); }

  function toast(msg) {
    var el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(window._tt);
    window._tt = setTimeout(function () { el.classList.add('hidden'); }, 2400);
  }

  // ===== Pure JS SHA-256 + HMAC-SHA256 (مطابق تماماً لـ keygen.html) =====
  function utf8(s) {
    var b = [];
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) b.push(c);
      else if (c < 0x800) b.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      else b.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
    return b;
  }
  function rrot(v, n) { return (v >>> n) | (v << (32 - n)); }
  function sha256(msg) {
    var K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    var d = msg.slice(), bl = d.length * 8; d.push(0x80);
    while ((d.length % 64) !== 56) d.push(0);
    var hi = Math.floor(bl / 0x100000000), lo = bl >>> 0;
    d.push((hi>>>24)&255,(hi>>>16)&255,(hi>>>8)&255,hi&255,(lo>>>24)&255,(lo>>>16)&255,(lo>>>8)&255,lo&255);
    var W = new Array(64);
    for (var i = 0; i < d.length; i += 64) {
      for (var t = 0; t < 16; t++) W[t] = (d[i+t*4]<<24)|(d[i+t*4+1]<<16)|(d[i+t*4+2]<<8)|d[i+t*4+3];
      for (t = 16; t < 64; t++) W[t] = (W[t-16]+(rrot(W[t-15],7)^rrot(W[t-15],18)^(W[t-15]>>>3))+W[t-7]+(rrot(W[t-2],17)^rrot(W[t-2],19)^(W[t-2]>>>10)))|0;
      var a=H[0],b=H[1],c=H[2],e=H[3],f=H[4],g=H[5],h=H[6],j=H[7];
      for (t = 0; t < 64; t++) {
        var t1=(j+(rrot(f,6)^rrot(f,11)^rrot(f,25))+((f&g)^((~f)&h))+K[t]+W[t])|0;
        var t2=((rrot(a,2)^rrot(a,13)^rrot(a,22))+((a&b)^(a&c)^(b&c)))|0;
        j=h;h=g;g=f;f=(e+t1)|0;e=c;c=b;b=a;a=(t1+t2)|0;
      }
      H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+e)|0;
      H[4]=(H[4]+f)|0;H[5]=(H[5]+g)|0;H[6]=(H[6]+h)|0;H[7]=(H[7]+j)|0;
    }
    var o = [];
    for (i = 0; i < 8; i++) o.push((H[i]>>>24)&255,(H[i]>>>16)&255,(H[i]>>>8)&255,H[i]&255);
    return o;
  }
  function hmacHex(key, msg) {
    var kb = utf8(key), mb = utf8(msg);
    if (kb.length > 64) kb = sha256(kb);
    while (kb.length < 64) kb.push(0);
    var ip=[], op=[];
    for (var i = 0; i < 64; i++) { ip.push(kb[i]^0x36); op.push(kb[i]^0x5c); }
    var out = sha256(op.concat(sha256(ip.concat(mb))));
    var hex = ''; for (i = 0; i < out.length; i++) hex += ('0' + out[i].toString(16)).slice(-2);
    return hex.toUpperCase();
  }

  function getHardwareId() {
    var id = localStorage.getItem(HWID_KEY);
    if (!id) {
      var chars = 'ABCDEF0123456789', p = function (n) { var s=''; for(var i=0;i<n;i++) s+=chars[Math.floor(Math.random()*chars.length)]; return s; };
      id = 'DZ-' + p(4) + '-' + p(4) + '-' + p(4);
      localStorage.setItem(HWID_KEY, id);
    }
    return id;
  }

  function checkLicense(key) {
    var hwid = getHardwareId();
    if (!key) return { status: 'trial', label: 'نسخة تجريبية', exp: 'غير محدد', rem: 'أدخل مفتاح التفعيل' };
    var parts = String(key).trim().toUpperCase().split('-');
    if (parts.length !== 4 || parts[0] !== 'DZPRO') return { status: 'invalid', label: 'مفتاح غير صالح', exp: 'غير صالح', rem: 'صيغة خاطئة' };
    var hs = hwid.replace(/^DZ-/, '').replace(/-/g, '').slice(0, 8);
    if (parts[1] !== hs || parts[3] !== hmacHex(LICENSE_SECRET, hs + '|' + parts[2]).slice(0, 12)) {
      return { status: 'invalid', label: 'مفتاح لا يطابق الجهاز', exp: 'غير صالح', rem: 'تحقق من المفتاح' };
    }
    if (parts[2] === 'LIFE') return { status: 'active', label: 'مفعّلة مدى الحياة', exp: 'مدى الحياة (LIFE)', rem: 'صلاحية غير محدودة' };
    if (!/^\d{8}$/.test(parts[2])) return { status: 'invalid', label: 'تاريخ غير صالح', exp: 'غير صالح', rem: '—' };
    var iso = parts[2].slice(0, 4) + '-' + parts[2].slice(4, 6) + '-' + parts[2].slice(6, 8);
    var now = new Date(), ts = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    var es = new Date(Number(parts[2].slice(0, 4)), Number(parts[2].slice(4, 6)) - 1, Number(parts[2].slice(6, 8)));
    var days = Math.round((es - ts) / 86400000);
    if (days < 0) return { status: 'expired', label: 'انتهت الصلاحية', exp: iso, rem: 'منتهية منذ ' + Math.abs(days) + ' يوم' };
    return { status: 'active', label: 'مفعّلة ونشطة', exp: iso, rem: days === 0 ? 'تنتهي اليوم' : 'متبقي ' + days + ' يوم' };
  }

  // ===== DATA STORE =====
  function defaultDb() {
    return {
      licenseKey: '',
      seq: 1,
      products: [
        { id: 1, name: 'تيشيرت بولو رجالي', cat: 'رجال', size: 'L', color: 'أزرق', cost: 1600, price: 2500, qty: 15, img: '' },
        { id: 2, name: 'فستان عصري', cat: 'نساء', size: 'M', color: 'وردي', cost: 2100, price: 3200, qty: 5, img: '' },
        { id: 3, name: 'حذاء رياضي', cat: 'أحذية', size: '42', color: 'أبيض', cost: 4200, price: 6200, qty: 6, img: '' },
        { id: 4, name: 'سروال جينز كلاسيك', cat: 'رجال', size: '32', color: 'أزرق غامق', cost: 3100, price: 4800, qty: 8, img: '' }
      ],
      clients: [{ id: 1, name: 'زبون عابر', phone: '', debt: 0, isDefault: true }],
      suppliers: [],
      sales: []
    };
  }
  function loadDb() {
    try { return JSON.parse(localStorage.getItem(STORE_KEY)) || defaultDb(); }
    catch (e) { return defaultDb(); }
  }
  var db = loadDb();
  function saveDb() { localStorage.setItem(STORE_KEY, JSON.stringify(db)); }

  var activeCat = 'الكل', cart = [];

  function openModal(title, html) { $('m-title').textContent = title; $('m-body').innerHTML = html; $('modal-bg').classList.remove('hidden'); }
  function closeModal() { $('modal-bg').classList.add('hidden'); }

  function renderAll() {
    renderLicense();
    renderPos();
    renderProducts();
    renderSales();
    renderParties();
  }

  function renderLicense() {
    var st = checkLicense(db.licenseKey);
    $('lic-pill').textContent = st.status === 'active' ? (st.rem === 'صلاحية غير محدودة' ? 'مدى الحياة' : st.rem) : st.label;
    $('set-lic-status').textContent = st.label;
    $('set-lic-exp').textContent = st.exp;
    $('set-lic-rem').textContent = st.rem;
    $('set-hwid').textContent = getHardwareId();
  }

  function renderPos() {
    var today = todayIso();
    var todaySales = db.sales.filter(function (s) { return s.date.slice(0, 10) === today; }).reduce(function (a, b) { return a + b.total; }, 0);
    var totalDebt = db.clients.reduce(function (a, b) { return a + Number(b.debt || 0); }, 0);
    $('kpi-today').textContent = fmt(todaySales);
    $('kpi-prods').textContent = db.products.length;
    $('kpi-debt').textContent = fmt(totalDebt);

    var cats = ['الكل'];
    db.products.forEach(function (p) { if (p.cat && cats.indexOf(p.cat) < 0) cats.push(p.cat); });
    $('pos-chips').innerHTML = cats.map(function (c) {
      return '<button type="button" class="chip' + (activeCat === c ? ' active' : '') + '" data-cat="' + esc(c) + '">' + esc(c) + '</button>';
    }).join('');

    var q = ($('pos-search').value || '').trim().toLowerCase();
    var list = db.products.filter(function (p) {
      if (activeCat !== 'الكل' && p.cat !== activeCat) return false;
      if (!q) return true;
      return (p.name + ' ' + p.size + ' ' + p.color).toLowerCase().indexOf(q) >= 0;
    });
    if (!list.length) { $('pos-grid').innerHTML = '<div class="empty">لا توجد منتجات مطابقة.</div>'; return; }
    $('pos-grid').innerHTML = list.map(function (p) {
      var th = p.img ? '<img src="' + p.img + '" alt="">' : '<svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M6 2L3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4z"/><line x1="3" y1="6" x2="21" y2="6"/></svg>';
      return '<div class="p-card" data-pid="' + p.id + '"><div class="p-thumb">' + th + '</div>' +
        '<div class="p-name">' + esc(p.name) + '</div>' +
        '<div class="p-meta"><span>' + esc(p.size || '-') + ' / ' + esc(p.color || '-') + '</span><span>متاح: ' + p.qty + '</span></div>' +
        '<div class="p-price">' + fmt(p.price) + '</div></div>';
    }).join('');
    renderCartBar();
  }

  function renderCartBar() {
    var bar = $('cart-bar');
    if (!cart.length) { bar.classList.add('hidden'); return; }
    var cnt = 0, tot = 0;
    cart.forEach(function (c) { cnt += c.qty; tot += c.qty * c.price; });
    $('cb-count').textContent = cnt + ' قطعة';
    $('cb-total').textContent = fmt(tot);
    bar.classList.remove('hidden');
  }

  function openCartModal() {
    var tot = cart.reduce(function (a, c) { return a + c.qty * c.price; }, 0);
    var opts = db.clients.map(function (c) { return '<option value="' + c.id + '">' + esc(c.name) + '</option>'; }).join('');
    var rows = cart.map(function (c, i) {
      return '<div class="list-item"><div class="li-info"><strong>' + esc(c.name) + '</strong><small>' + esc(c.size) + ' • ' + fmt(c.price) + '</small></div>' +
        '<div class="li-acts"><button type="button" class="qty-btn" data-qa="-1" data-i="' + i + '">-</button><span>' + c.qty + '</span><button type="button" class="qty-btn" data-qa="1" data-i="' + i + '">+</button></div></div>';
    }).join('');
    openModal('إتمام البيع', rows +
      '<div class="field mt-8"><label class="lbl">العميل</label><select id="c-client" class="select">' + opts + '</select></div>' +
      '<div class="grid-2"><div class="field"><label class="lbl">خصم (دج)</label><input id="c-disc" class="input" type="number" value="0"></div>' +
      '<div class="field"><label class="lbl">المدفوع (فارغ = نقدي)</label><input id="c-paid" class="input" type="number" placeholder="' + tot + '"></div></div>' +
      '<button type="button" id="btn-confirm-sale" class="btn btn-green btn-full">حفظ الفاتورة (' + fmt(tot) + ')</button>');
    $('m-body').querySelectorAll('[data-qa]').forEach(function (b) {
      b.addEventListener('click', function () {
        var i = Number(b.getAttribute('data-i')), d = Number(b.getAttribute('data-qa'));
        cart[i].qty += d;
        if (cart[i].qty <= 0) cart.splice(i, 1);
        renderCartBar();
        if (!cart.length) closeModal(); else openCartModal();
      });
    });
    $('btn-confirm-sale').addEventListener('click', function () {
      var sub = cart.reduce(function (a, c) { return a + c.qty * c.price; }, 0);
      var disc = Math.max(0, Number($('c-disc').value || 0));
      var total = Math.max(0, sub - disc);
      var paidRaw = $('c-paid').value;
      var paid = paidRaw !== '' ? Math.min(total, Math.max(0, Number(paidRaw))) : total;
      var rem = total - paid;
      var cl = db.clients.find(function (x) { return x.id === Number($('c-client').value); }) || db.clients[0];
      if (rem > 0 && cl.isDefault) return toast('اختر عميلاً مسجلاً لتسجيل الدين');
      cart.forEach(function (ci) {
        var pr = db.products.find(function (p) { return p.id === ci.id; });
        if (pr) pr.qty = Math.max(0, pr.qty - ci.qty);
      });
      if (rem > 0) cl.debt = Number(cl.debt || 0) + rem;
      var invNo = 'FAC-' + new Date().getFullYear() + '-' + String(db.seq++).padStart(4, '0');
      db.sales.unshift({
        id: Date.now(), no: invNo, date: new Date().toISOString().replace('T', ' ').slice(0, 16),
        clientId: cl.id, clientName: cl.name,
        items: cart.map(function (c) { return { id: c.id, name: c.name, size: c.size, qty: c.qty, price: c.price }; }),
        total: total, paid: paid, rem: rem
      });
      saveDb(); cart = []; closeModal(); renderAll(); toast('تم حفظ الفاتورة ' + invNo);
    });
  }

  function renderProducts() {
    var q = ($('prod-search').value || '').trim().toLowerCase();
    var list = db.products.filter(function (p) { return !q || (p.name + ' ' + p.cat).toLowerCase().indexOf(q) >= 0; });
    if (!list.length) { $('prod-list').innerHTML = '<div class="empty">لا توجد منتجات.</div>'; return; }
    $('prod-list').innerHTML = list.map(function (p) {
      return '<div class="list-item"><div class="li-info"><strong>' + esc(p.name) + '</strong><small>' + esc(p.cat) + ' • ' + esc(p.size) + ' • ' + esc(p.color) + ' • متاح: ' + p.qty + ' • ' + fmt(p.price) + '</small></div>' +
        '<button type="button" class="btn btn-red btn-sm" data-dp="' + p.id + '">حذف</button></div>';
    }).join('');
    $('prod-list').querySelectorAll('[data-dp]').forEach(function (b) {
      b.addEventListener('click', function () {
        if (!confirm('حذف المنتج؟')) return;
        db.products = db.products.filter(function (x) { return x.id !== Number(b.getAttribute('data-dp')); });
        saveDb(); renderAll();
      });
    });
  }

  function renderSales() {
    if (!db.sales.length) { $('sales-list').innerHTML = '<div class="empty">لا توجد مبيعات بعد.</div>'; return; }
    $('sales-list').innerHTML = db.sales.map(function (s) {
      var names = (s.items || []).map(function (i) { return i.name + ' (' + i.size + ')'; }).join('، ');
      return '<div class="list-item"><div class="li-info"><strong>' + esc(s.no) + ' — ' + esc(s.clientName) + '</strong>' +
        '<small>' + esc(names) + '</small><small>' + esc(s.date) + ' • ' + fmt(s.total) + (s.rem > 0 ? ' • دين: ' + fmt(s.rem) : '') + '</small></div>' +
        '<button type="button" class="btn btn-red btn-sm" data-ds="' + s.id + '">حذف</button></div>';
    }).join('');
    $('sales-list').querySelectorAll('[data-ds]').forEach(function (b) {
      b.addEventListener('click', function () {
        if (!confirm('حذف الفاتورة وإرجاع المخزون؟')) return;
        var id = Number(b.getAttribute('data-ds'));
        var s = db.sales.find(function (x) { return x.id === id; });
        if (s) {
          (s.items || []).forEach(function (i) {
            var p = db.products.find(function (x) { return x.id === i.id; });
            if (p) p.qty += i.qty;
          });
          if (s.rem > 0) {
            var cl = db.clients.find(function (x) { return x.id === s.clientId; });
            if (cl) cl.debt = Math.max(0, Number(cl.debt || 0) - s.rem);
          }
        }
        db.sales = db.sales.filter(function (x) { return x.id !== id; });
        saveDb(); renderAll(); toast('تم حذف الفاتورة');
      });
    });
  }

  function renderParties() {
    var cs = db.clients.filter(function (c) { return !c.isDefault; });
    $('clients-list').innerHTML = cs.length ? cs.map(function (c) {
      return '<div class="list-item"><div class="li-info"><strong>' + esc(c.name) + '</strong><small>' + esc(c.phone || '-') + ' • دين: ' + fmt(c.debt) + '</small></div>' +
        '<div class="li-acts">' + (c.debt > 0 ? '<button type="button" class="btn btn-green btn-sm" data-pc="' + c.id + '">تسديد</button>' : '') +
        '<button type="button" class="btn btn-red btn-sm" data-dc="' + c.id + '">حذف</button></div></div>';
    }).join('') : '<div class="empty">لا يوجد عملاء مسجلون.</div>';
    $('clients-list').querySelectorAll('[data-pc]').forEach(function (b) {
      b.addEventListener('click', function () {
        var amt = Number(prompt('المبلغ المدفوع (دج):') || 0);
        var cl = db.clients.find(function (x) { return x.id === Number(b.getAttribute('data-pc')); });
        if (cl && amt > 0) { cl.debt = Math.max(0, cl.debt - amt); saveDb(); renderAll(); }
      });
    });
    $('clients-list').querySelectorAll('[data-dc]').forEach(function (b) {
      b.addEventListener('click', function () {
        if (!confirm('حذف العميل؟')) return;
        db.clients = db.clients.filter(function (x) { return x.id !== Number(b.getAttribute('data-dc')); });
        saveDb(); renderAll();
      });
    });

    $('suppliers-list').innerHTML = db.suppliers.length ? db.suppliers.map(function (s) {
      return '<div class="list-item"><div class="li-info"><strong>' + esc(s.name) + '</strong><small>' + esc(s.phone || '-') + '</small></div>' +
        '<button type="button" class="btn btn-red btn-sm" data-dsup="' + s.id + '">حذف</button></div>';
    }).join('') : '<div class="empty">لا يوجد موردون مسجلون.</div>';
    $('suppliers-list').querySelectorAll('[data-dsup]').forEach(function (b) {
      b.addEventListener('click', function () {
        if (!confirm('حذف المورد؟')) return;
        db.suppliers = db.suppliers.filter(function (x) { return x.id !== Number(b.getAttribute('data-dsup')); });
        saveDb(); renderAll();
      });
    });
  }

  // ===== EVENTS =====
  document.querySelectorAll('.bnav-btn').forEach(function (b) {
    b.addEventListener('click', function () {
      var tab = b.getAttribute('data-tab');
      document.querySelectorAll('.bnav-btn').forEach(function (x) { x.classList.toggle('active', x === b); });
      ['pos', 'products', 'sales', 'parties', 'settings'].forEach(function (v) { $('view-' + v).classList.toggle('hidden', v !== tab); });
    });
  });
  $('pos-search').addEventListener('input', renderPos);
  $('prod-search').addEventListener('input', renderProducts);
  $('pos-chips').addEventListener('click', function (e) {
    var b = e.target.closest('[data-cat]'); if (!b) return;
    activeCat = b.getAttribute('data-cat'); renderPos();
  });
  $('pos-grid').addEventListener('click', function (e) {
    var c = e.target.closest('[data-pid]'); if (!c) return;
    var p = db.products.find(function (x) { return x.id === Number(c.getAttribute('data-pid')); });
    if (!p || p.qty <= 0) return toast('نفدت الكمية');
    var ex = cart.find(function (i) { return i.id === p.id; });
    if (ex) { if (ex.qty >= p.qty) return toast('تم بلوغ الكمية المتاحة'); ex.qty++; }
    else cart.push({ id: p.id, name: p.name, size: p.size, price: p.price, qty: 1 });
    renderCartBar(); toast('أُضيف إلى السلة');
  });
  $('btn-open-cart').addEventListener('click', openCartModal);
  $('m-close').addEventListener('click', closeModal);

  $('btn-add-prod').addEventListener('click', function () {
    openModal('إضافة منتج جديد',
      '<div class="field"><label class="lbl">اسم المنتج *</label><input id="np-n" class="input"></div>' +
      '<div class="grid-2"><div class="field"><label class="lbl">الفئة</label><input id="np-c" class="input" value="رجال"></div>' +
      '<div class="field"><label class="lbl">المقاس</label><input id="np-s" class="input" placeholder="M / 42"></div></div>' +
      '<div class="grid-2"><div class="field"><label class="lbl">اللون</label><input id="np-col" class="input"></div>' +
      '<div class="field"><label class="lbl">الكمية</label><input id="np-q" class="input" type="number" value="1"></div></div>' +
      '<div class="grid-2"><div class="field"><label class="lbl">سعر الشراء</label><input id="np-cost" class="input" type="number" value="0"></div>' +
      '<div class="field"><label class="lbl">سعر البيع *</label><input id="np-p" class="input" type="number" value="0"></div></div>' +
      '<button type="button" id="np-save" class="btn btn-gold btn-full">حفظ المنتج</button>');
    $('np-save').addEventListener('click', function () {
      var n = $('np-n').value.trim(), pr = Number($('np-p').value || 0);
      if (!n || pr <= 0) return toast('أدخل الاسم وسعر البيع');
      db.products.unshift({ id: Date.now(), name: n, cat: $('np-c').value.trim() || 'عام', size: $('np-s').value.trim(), color: $('np-col').value.trim(), qty: Number($('np-q').value || 1), cost: Number($('np-cost').value || 0), price: pr, img: '' });
      saveDb(); closeModal(); renderAll(); toast('تمت الإضافة');
    });
  });

  $('btn-add-client').addEventListener('click', function () {
    openModal('إضافة عميل', '<div class="field"><label class="lbl">الاسم *</label><input id="ac-n" class="input"></div><div class="field"><label class="lbl">الهاتف</label><input id="ac-p" class="input"></div><button type="button" id="ac-save" class="btn btn-navy btn-full">حفظ</button>');
    $('ac-save').addEventListener('click', function () {
      if (!$('ac-n').value.trim()) return toast('أدخل الاسم');
      db.clients.push({ id: Date.now(), name: $('ac-n').value.trim(), phone: $('ac-p').value.trim(), debt: 0 });
      saveDb(); closeModal(); renderAll();
    });
  });
  $('btn-add-supplier').addEventListener('click', function () {
    openModal('إضافة مورد', '<div class="field"><label class="lbl">الاسم *</label><input id="as-n" class="input"></div><div class="field"><label class="lbl">الهاتف</label><input id="as-p" class="input"></div><button type="button" id="as-save" class="btn btn-gold btn-full">حفظ</button>');
    $('as-save').addEventListener('click', function () {
      if (!$('as-n').value.trim()) return toast('أدخل الاسم');
      db.suppliers.push({ id: Date.now(), name: $('as-n').value.trim(), phone: $('as-p').value.trim() });
      saveDb(); closeModal(); renderAll();
    });
  });

  $('btn-copy-hw').addEventListener('click', function () {
    var hw = getHardwareId();
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(hw).then(function () { toast('تم نسخ بصمة الجهاز'); });
    else toast(hw);
  });
  $('btn-act-lic').addEventListener('click', function () {
    var k = ($('set-lic-key').value || '').trim().toUpperCase();
    var st = checkLicense(k);
    if (st.status !== 'active') return toast(st.label);
    db.licenseKey = k; saveDb(); $('set-lic-key').value = ''; renderLicense(); toast('تم تفعيل النسخة بنجاح');
  });

  $('btn-exp-json').addEventListener('click', function () {
    var blob = new Blob([JSON.stringify(db, null, 2)], { type: 'application/json' });
    var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'DZ-Commerce-Mobile-Backup.json'; a.click();
  });
  $('btn-imp-json').addEventListener('click', function () { $('imp-file').click(); });
  $('imp-file').addEventListener('change', function (e) {
    var f = e.target.files[0]; if (!f) return;
    var r = new FileReader();
    r.onload = function () {
      try { db = JSON.parse(r.result); saveDb(); renderAll(); toast('تمت الاستعادة بنجاح'); }
      catch (err) { toast('ملف غير صالح'); }
    };
    r.readAsText(f);
  });

  if ('serviceWorker' in navigator) {
    window.addEventListener('load', function () { navigator.serviceWorker.register('./sw.js').catch(function () {}); });
  }
  renderAll();
})();
