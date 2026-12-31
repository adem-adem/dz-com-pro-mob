/* DZ Commerce PRO — Mobile v2.0.0 (Desktop-Parity Offline Engine) */
(function () {
  'use strict';

  var DB_KEY = 'dz_commerce_pro_mobile_v2_db';
  var HWID_KEY = 'dz_commerce_mobile_hwid';
  var LIC_KEY = 'dz_commerce_pro_mobile_v2_lic';
  var LICENSE_SECRET = 'DZ-COMMERCE-PRO-CHANGE-THIS-SECRET-2026';

  var PAGE_TITLES = {
    home: 'الرئيسية',
    sales: 'المبيعات ونقطة البيع',
    purchases: 'المشتريات',
    stock: 'المخزون والمنتجات',
    clients: 'العملاء والديون',
    suppliers: 'الموردون',
    expenses: 'المصاريف',
    reports: 'التقارير والأرباح',
    settings: 'الإعدادات',
    backup: 'النسخ الاحتياطي',
    about: 'حول البرنامج'
  };

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }
  function fmt(n) {
    return Math.round(Number(n || 0)).toLocaleString('en-US') + ' دج';
  }
  function todayIso() { return new Date().toISOString().slice(0, 10); }
  function uid(prefix) { return prefix + '_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 6); }
  function toast(msg) {
    var el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(window._dzToast);
    window._dzToast = setTimeout(function () { el.classList.add('hidden'); }, 2400);
  }

  // ===== Pure JS SHA-256 + HMAC-SHA256 (مطابق تماماً لـ keygen.html ونسخة الحاسوب) =====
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
    var K = [
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ];
    var H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    var d = msg.slice(), bl = d.length * 8;
    d.push(0x80);
    while ((d.length % 64) !== 56) d.push(0);
    var hi = Math.floor(bl / 0x100000000), lo = bl >>> 0;
    d.push((hi>>>24)&255,(hi>>>16)&255,(hi>>>8)&255,hi&255,(lo>>>24)&255,(lo>>>16)&255,(lo>>>8)&255,lo&255);
    var W = new Array(64);
    for (var i = 0; i < d.length; i += 64) {
      for (var t = 0; t < 16; t++) {
        W[t] = (d[i+t*4]<<24)|(d[i+t*4+1]<<16)|(d[i+t*4+2]<<8)|d[i+t*4+3];
      }
      for (t = 16; t < 64; t++) {
        W[t] = (W[t-16] + (rrot(W[t-15],7)^rrot(W[t-15],18)^(W[t-15]>>>3)) + W[t-7] + (rrot(W[t-2],17)^rrot(W[t-2],19)^(W[t-2]>>>10)))|0;
      }
      var a=H[0],b=H[1],c=H[2],e=H[3],f=H[4],g=H[5],h=H[6],j=H[7];
      for (t = 0; t < 64; t++) {
        var t1 = (j + (rrot(f,6)^rrot(f,11)^rrot(f,25)) + ((f&g)^((~f)&h)) + K[t] + W[t])|0;
        var t2 = ((rrot(a,2)^rrot(a,13)^rrot(a,22)) + ((a&b)^(a&c)^(b&c)))|0;
        j=h; h=g; g=f; f=(e+t1)|0; e=c; c=b; b=a; a=(t1+t2)|0;
      }
      H[0]=(H[0]+a)|0; H[1]=(H[1]+b)|0; H[2]=(H[2]+c)|0; H[3]=(H[3]+e)|0;
      H[4]=(H[4]+f)|0; H[5]=(H[5]+g)|0; H[6]=(H[6]+h)|0; H[7]=(H[7]+j)|0;
    }
    var o = [];
    for (i = 0; i < 8; i++) o.push((H[i]>>>24)&255,(H[i]>>>16)&255,(H[i]>>>8)&255,H[i]&255);
    return o;
  }
  function hmacHex(key, msg) {
    var kb = utf8(key), mb = utf8(msg);
    if (kb.length > 64) kb = sha256(kb);
    while (kb.length < 64) kb.push(0);
    var ip = [], op = [];
    for (var i = 0; i < 64; i++) { ip.push(kb[i]^0x36); op.push(kb[i]^0x5c); }
    var out = sha256(op.concat(sha256(ip.concat(mb))));
    var hex = '';
    for (i = 0; i < out.length; i++) hex += ('0' + out[i].toString(16)).slice(-2);
    return hex.toUpperCase();
  }

  function getHardwareId() {
    var id = localStorage.getItem(HWID_KEY);
    if (!id) {
      var chars = 'ABCDEF0123456789';
      var seg = function (n) {
        var s = '';
        for (var i = 0; i < n; i++) s += chars[Math.floor(Math.random() * chars.length)];
        return s;
      };
      id = 'DZ-' + seg(4) + '-' + seg(4) + '-' + seg(4);
      localStorage.setItem(HWID_KEY, id);
    }
    return id;
  }

  function signPayload(hwidShort, expiryToken) {
    return hmacHex(LICENSE_SECRET, hwidShort + '|' + expiryToken).slice(0, 12);
  }

  function verifyKey(rawKey, hwid) {
    var key = String(rawKey || '').trim().toUpperCase();
    var parts = key.split('-');
    if (parts.length !== 4 || parts[0] !== 'DZPRO') {
      return { valid: false, reason: 'صيغة مفتاح التفعيل غير صحيحة (يجب أن يبدأ بـ DZPRO-).' };
    }
    var hwidShort = parts[1], expiryToken = parts[2], sig = parts[3];
    var expectedShort = hwid.replace(/^DZ-/, '').replace(/-/g, '').slice(0, 8);
    if (hwidShort !== expectedShort) {
      return { valid: false, reason: 'هذا المفتاح مخصص لجهاز آخر.' };
    }
    if (sig !== signPayload(hwidShort, expiryToken)) {
      return { valid: false, reason: 'توقيع المفتاح غير صالح.' };
    }
    if (expiryToken === 'LIFE') {
      return { valid: true, key: key, expiresAt: 'LIFETIME' };
    }
    if (!/^\d{8}$/.test(expiryToken)) {
      return { valid: false, reason: 'تاريخ انتهاء الترخيص غير صالح.' };
    }
    var y = expiryToken.slice(0, 4), m = expiryToken.slice(4, 6), d = expiryToken.slice(6, 8);
    var exp = new Date(y + '-' + m + '-' + d + 'T23:59:59');
    if (Date.now() > exp.getTime()) {
      return { valid: false, reason: 'انتهت صلاحية مفتاح التفعيل في ' + y + '-' + m + '-' + d };
    }
    return { valid: true, key: key, expiresAt: y + '-' + m + '-' + d };
  }

  function calcRemaining(expiresAt) {
    if (expiresAt === 'LIFETIME') {
      return { expiryLabel: 'مدى الحياة (LIFE)', daysLeft: null, remainingLabel: 'صلاحية غير محدودة', badge: 'مدى الحياة' };
    }
    var p = String(expiresAt || '').split('-');
    if (p.length !== 3) {
      return { expiryLabel: 'غير محدد', daysLeft: null, remainingLabel: '—', badge: 'غير مفعّل' };
    }
    var exp = new Date(p[0] + '-' + p[1] + '-' + p[2] + 'T23:59:59');
    var days = Math.max(0, Math.ceil((exp.getTime() - Date.now()) / 86400000));
    return {
      expiryLabel: expiresAt,
      daysLeft: days,
      remainingLabel: days === 0 ? 'ينتهي اليوم' : (days + ' يوم متبقٍ'),
      badge: days + ' يوم'
    };
  }

  function getActiveLicense() {
    var saved = localStorage.getItem(LIC_KEY);
    if (!saved) return { valid: false };
    var v = verifyKey(saved, getHardwareId());
    if (!v.valid) return { valid: false, reason: v.reason };
    return v;
  }

  // ===== Default Database =====
  function defaultDb() {
    var t = todayIso();
    return {
      settings: {
        storeName: 'DZ Commerce PRO',
        phone: '0550 00 00 00',
        address: 'الجزائر العاصمة',
        invPrefix: 'FAC-',
        footer: 'شكراً لزيارتكم — نرحب بكم دائماً'
      },
      seq: { sale: 1, purchase: 1 },
      lastBackup: '',
      products: [
        { id: 'p1', name: 'قميص رجالي كلاسيكي', category: 'ملابس', barcode: '613001', size: 'L', color: 'أبيض', cost: 1800, price: 3200, qty: 14, minQty: 4 },
        { id: 'p2', name: 'سروال جينز سليم', category: 'ملابس', barcode: '613002', size: '32', color: 'أزرق', cost: 2400, price: 4200, qty: 9, minQty: 3 },
        { id: 'p3', name: 'حذاء رياضي جلد', category: 'أحذية', barcode: '613003', size: '42', color: 'أسود', cost: 4500, price: 6900, qty: 2, minQty: 3 },
        { id: 'p4', name: 'سترة شتوية مبطنة', category: 'ملابس', barcode: '613004', size: 'XL', color: 'كحلي', cost: 5200, price: 8500, qty: 6, minQty: 2 }
      ],
      clients: [
        { id: 'c_walk', name: 'عميل عابر (نقدي)', phone: '—', debt: 0, isDefault: true },
        { id: 'c1', name: 'محمد بن علي', phone: '0551 22 33 44', debt: 2500 }
      ],
      suppliers: [
        { id: 's_walk', name: 'مورد عابر (نقدي)', phone: '—', debt: 0, isDefault: true },
        { id: 's1', name: 'ورشة النخبة للألبسة', phone: '0661 88 77 66', debt: 0 }
      ],
      sales: [
        {
          id: 'sale_demo',
          number: 'FAC-0001',
          date: t,
          clientId: 'c_walk',
          clientName: 'عميل عابر (نقدي)',
          items: [{ productId: 'p1', name: 'قميص رجالي كلاسيكي', qty: 2, cost: 1800, price: 3200 }],
          subtotal: 6400,
          discount: 0,
          total: 6400,
          paid: 6400,
          remain: 0
        }
      ],
      purchases: [
        {
          id: 'pur_demo',
          number: 'ACH-0001',
          date: t,
          supplierId: 's1',
          supplierName: 'ورشة النخبة للألبسة',
          productId: 'p1',
          productName: 'قميص رجالي كلاسيكي',
          qty: 10,
          cost: 1800,
          total: 18000,
          paid: 18000,
          remain: 0,
          note: 'رصيد افتتاحي'
        }
      ],
      expenses: [
        { id: 'exp_demo', date: t, category: 'كهرباء وماء', note: 'فاتورة المحل', amount: 1500 }
      ]
    };
  }

  var db = null;
  var cart = [];
  var editingProdId = null;
  var activePayment = null;

  function loadDb() {
    try {
      var raw = localStorage.getItem(DB_KEY);
      if (!raw) {
        db = defaultDb();
        saveDb();
        return;
      }
      db = JSON.parse(raw);
      if (!db.settings) db.settings = defaultDb().settings;
      if (!db.seq) db.seq = { sale: (db.sales || []).length + 1, purchase: (db.purchases || []).length + 1 };
      if (!Array.isArray(db.products)) db.products = [];
      if (!Array.isArray(db.clients)) db.clients = defaultDb().clients;
      if (!Array.isArray(db.suppliers)) db.suppliers = defaultDb().suppliers;
      if (!Array.isArray(db.sales)) db.sales = [];
      if (!Array.isArray(db.purchases)) db.purchases = [];
      if (!Array.isArray(db.expenses)) db.expenses = [];
    } catch (e) {
      db = defaultDb();
      saveDb();
    }
  }
  function saveDb() {
    localStorage.setItem(DB_KEY, JSON.stringify(db));
  }

  // ===== Navigation =====
  function openDrawer() {
    $('sidebar').classList.add('open');
    $('drawer-backdrop').classList.remove('hidden');
  }
  function closeDrawer() {
    $('sidebar').classList.remove('open');
    $('drawer-backdrop').classList.add('hidden');
  }

  function showPage(page, subTab) {
    var pages = document.querySelectorAll('.page');
    for (var i = 0; i < pages.length; i++) pages[i].classList.remove('active');
    var target = $('page-' + page);
    if (target) target.classList.add('active');

    var navBtns = document.querySelectorAll('.nav-item');
    for (i = 0; i < navBtns.length; i++) {
      navBtns[i].classList.toggle('active', navBtns[i].getAttribute('data-page') === page);
    }
    var bBtns = document.querySelectorAll('.bnav-btn[data-page]');
    for (i = 0; i < bBtns.length; i++) {
      bBtns[i].classList.toggle('active', bBtns[i].getAttribute('data-page') === page);
    }
    $('topbar-page-title').textContent = PAGE_TITLES[page] || page;
    closeDrawer();

    if (subTab) switchTab(page, subTab);
    renderPage(page);
    window.scrollTo(0, 0);
  }

  function switchTab(group, tab) {
    var btns = document.querySelectorAll('.tab-btn[data-tab-group="' + group + '"]');
    for (var i = 0; i < btns.length; i++) {
      btns[i].classList.toggle('active', btns[i].getAttribute('data-tab') === tab);
    }
    if (group === 'sales') {
      $('sales-tab-pos').classList.toggle('hidden', tab !== 'pos');
      $('sales-tab-history').classList.toggle('hidden', tab !== 'history');
      if (tab === 'history') renderSalesHistory();
    } else if (group === 'purchases') {
      $('purchases-tab-new').classList.toggle('hidden', tab !== 'new');
      $('purchases-tab-history').classList.toggle('hidden', tab !== 'history');
      if (tab === 'history') renderPurchasesHistory();
    }
  }

  function renderPage(page) {
    if (page === 'home') renderHome();
    else if (page === 'sales') { renderPosProducts(); renderPosClients(); renderCart(); renderSalesHistory(); }
    else if (page === 'purchases') { renderPurchaseSelectors(); renderPurchasesHistory(); }
    else if (page === 'stock') renderStock();
    else if (page === 'clients') renderClients();
    else if (page === 'suppliers') renderSuppliers();
    else if (page === 'expenses') renderExpenses();
    else if (page === 'reports') renderReports();
    else if (page === 'settings') renderSettings();
    else if (page === 'backup') renderBackup();
    else if (page === 'about') renderAbout();
  }

  function updateLicenseUi() {
    var lic = getActiveLicense();
    var hwid = getHardwareId();
    $('lock-hwid').textContent = hwid;
    if (!lic.valid) {
      $('lock-screen').classList.remove('hidden');
      $('app-shell').classList.add('hidden');
      if (lic.reason) {
        $('lock-error').textContent = lic.reason;
        $('lock-error').classList.remove('hidden');
      }
      return false;
    }
    $('lock-screen').classList.add('hidden');
    $('app-shell').classList.remove('hidden');
    var rem = calcRemaining(lic.expiresAt);
    $('topbar-lic-badge').textContent = rem.badge;
    $('sidebar-lic-info').textContent = rem.expiryLabel + ' — ' + rem.remainingLabel;
    $('topbar-store-name').textContent = db.settings.storeName || 'DZ Commerce PRO';
    return true;
  }

  // ===== Helper: Product names summary =====
  function saleItemsText(sale) {
    if (!sale.items || !sale.items.length) return '—';
    return sale.items.map(function (it) { return it.name + ' (×' + it.qty + ')'; }).join('، ');
  }

  // ===== 1. HOME =====
  function renderHome() {
    var t = todayIso();
    var salesToday = 0, profitToday = 0;
    db.sales.forEach(function (s) {
      if (s.date === t) {
        salesToday += Number(s.total || 0);
        var cogs = (s.items || []).reduce(function (a, it) { return a + Number(it.cost || 0) * Number(it.qty || 0); }, 0);
        profitToday += (Number(s.total || 0) - cogs);
      }
    });
    var expToday = db.expenses.reduce(function (a, e) { return e.date === t ? a + Number(e.amount || 0) : a; }, 0);
    var clientDebt = db.clients.reduce(function (a, c) { return a + Number(c.debt || 0); }, 0);
    var lowList = db.products.filter(function (p) { return Number(p.qty) <= Number(p.minQty || 0); });

    $('kpi-sales-today').textContent = fmt(salesToday);
    $('kpi-profit-today').textContent = fmt(profitToday - expToday);
    $('kpi-client-debt').textContent = fmt(clientDebt);
    $('kpi-low-stock').textContent = String(lowList.length);

    var recent = db.sales.slice().reverse().slice(0, 5);
    $('home-recent-sales').innerHTML = recent.length ? recent.map(function (s) {
      return '<tr>' +
        '<td><strong class="ltr">' + esc(s.number) + '</strong></td>' +
        '<td>' + esc(saleItemsText(s)) + '</td>' +
        '<td>' + esc(s.clientName) + '</td>' +
        '<td><strong>' + esc(fmt(s.total)) + '</strong></td>' +
      '</tr>';
    }).join('') : '<tr><td colspan="4" class="empty-row">لا توجد مبيعات بعد</td></tr>';

    $('home-low-stock').innerHTML = lowList.length ? lowList.map(function (p) {
      var badge = Number(p.qty) <= 0 ? 'badge-danger' : 'badge-warn';
      return '<tr>' +
        '<td><strong>' + esc(p.name) + '</strong></td>' +
        '<td>' + esc((p.size || '—') + ' / ' + (p.color || '—')) + '</td>' +
        '<td><span class="badge ' + badge + '">' + esc(p.qty) + '</span></td>' +
        '<td>' + esc(p.minQty || 0) + '</td>' +
      '</tr>';
    }).join('') : '<tr><td colspan="4" class="empty-row">كل المنتجات في حالة جيدة</td></tr>';
  }

  // ===== 2. SALES / POS =====
  function renderPosClients() {
    var sel = $('pos-client');
    var cur = sel.value;
    sel.innerHTML = db.clients.map(function (c) {
      return '<option value="' + esc(c.id) + '">' + esc(c.name) + (c.debt > 0 ? ' (دين: ' + fmt(c.debt) + ')' : '') + '</option>';
    }).join('');
    if (cur && db.clients.some(function (c) { return c.id === cur; })) sel.value = cur;
  }

  function renderPosProducts() {
    var q = ($('pos-search').value || '').trim().toLowerCase();
    var list = db.products.filter(function (p) {
      if (!q) return true;
      return (p.name || '').toLowerCase().indexOf(q) >= 0 ||
             (p.barcode || '').toLowerCase().indexOf(q) >= 0 ||
             (p.size || '').toLowerCase().indexOf(q) >= 0 ||
             (p.color || '').toLowerCase().indexOf(q) >= 0;
    });
    $('pos-products').innerHTML = list.length ? list.map(function (p) {
      var disabled = Number(p.qty) <= 0 ? ' disabled' : '';
      return '<div class="pos-prod">' +
        '<div>' +
          '<div class="pos-prod-name">' + esc(p.name) + '</div>' +
          '<div class="pos-prod-meta">' + esc(p.category || 'عام') + ' | مقاس: ' + esc(p.size || '—') + ' | لون: ' + esc(p.color || '—') + ' | متوفر: ' + esc(p.qty) + '</div>' +
        '</div>' +
        '<div class="flex-gap">' +
          '<span class="pos-prod-price">' + esc(fmt(p.price)) + '</span>' +
          '<button type="button" class="btn btn-sm btn-primary" data-add-cart="' + esc(p.id) + '"' + disabled + '>+</button>' +
        '</div>' +
      '</div>';
    }).join('') : '<div class="empty-row">لا توجد منتجات مطابقة</div>';
  }

  function addToCart(pid) {
    var prod = db.products.find(function (p) { return p.id === pid; });
    if (!prod || Number(prod.qty) <= 0) return toast('المنتج غير متوفر في المخزون');
    var existing = cart.find(function (it) { return it.productId === pid; });
    if (existing) {
      if (existing.qty >= Number(prod.qty)) return toast('وصلت للكمية المتوفرة بالمخزون');
      existing.qty += 1;
    } else {
      cart.push({ productId: prod.id, name: prod.name, price: Number(prod.price), cost: Number(prod.cost || 0), qty: 1 });
    }
    renderCart();
  }

  function renderCart() {
    var box = $('pos-cart');
    if (!cart.length) {
      box.innerHTML = '<div class="empty-row">السلة فارغة — اختر منتجات من القائمة</div>';
    } else {
      box.innerHTML = cart.map(function (it) {
        return '<div class="cart-item">' +
          '<div>' +
            '<strong>' + esc(it.name) + '</strong>' +
            '<div class="card-sub">' + esc(fmt(it.price)) + ' × ' + esc(it.qty) + ' = ' + esc(fmt(it.price * it.qty)) + '</div>' +
          '</div>' +
          '<div class="qty-ctrl">' +
            '<button type="button" class="qty-btn" data-cart-dec="' + esc(it.productId) + '">-</button>' +
            '<span>' + esc(it.qty) + '</span>' +
            '<button type="button" class="qty-btn" data-cart-inc="' + esc(it.productId) + '">+</button>' +
          '</div>' +
        '</div>';
      }).join('');
    }
    var subtotal = cart.reduce(function (a, it) { return a + it.price * it.qty; }, 0);
    var discount = Math.max(0, Number($('pos-discount').value || 0));
    var total = Math.max(0, subtotal - discount);
    var rawPaid = $('pos-paid').value;
    var paid = rawPaid === '' ? total : Math.max(0, Math.min(total, Number(rawPaid)));
    var remain = Math.max(0, total - paid);
    $('pos-subtotal').textContent = fmt(subtotal);
    $('pos-discount-val').textContent = fmt(discount);
    $('pos-total').textContent = fmt(total);
    $('pos-remain').textContent = fmt(remain);
  }

  function completeSale() {
    if (!cart.length) return toast('أضف منتجاً واحداً على الأقل');
    var clientId = $('pos-client').value;
    var client = db.clients.find(function (c) { return c.id === clientId; }) || db.clients[0];
    var subtotal = cart.reduce(function (a, it) { return a + it.price * it.qty; }, 0);
    var discount = Math.max(0, Number($('pos-discount').value || 0));
    var total = Math.max(0, subtotal - discount);
    var rawPaid = $('pos-paid').value;
    var paid = rawPaid === '' ? total : Math.max(0, Math.min(total, Number(rawPaid)));
    var remain = Math.max(0, total - paid);

    // Deduct stock
    cart.forEach(function (it) {
      var prod = db.products.find(function (p) { return p.id === it.productId; });
      if (prod) prod.qty = Math.max(0, Number(prod.qty) - it.qty);
    });
    if (remain > 0 && client && !client.isDefault) {
      client.debt = Number(client.debt || 0) + remain;
    }

    db.seq.sale = (db.seq.sale || 1) + 1;
    var invNum = (db.settings.invPrefix || 'FAC-') + String(db.seq.sale).padStart(4, '0');
    var sale = {
      id: uid('sale'),
      number: invNum,
      date: todayIso(),
      clientId: client ? client.id : 'c_walk',
      clientName: client ? client.name : 'عميل عابر (نقدي)',
      items: cart.slice(),
      subtotal: subtotal,
      discount: discount,
      total: total,
      paid: paid,
      remain: remain
    };
    db.sales.push(sale);
    saveDb();

    cart = [];
    $('pos-discount').value = '0';
    $('pos-paid').value = '';
    renderPosProducts();
    renderPosClients();
    renderCart();
    renderSalesHistory();
    openReceipt(sale);
    toast('تم تسجيل الفاتورة ' + invNum);
  }

  function renderSalesHistory() {
    var q = ($('sales-history-search').value || '').trim().toLowerCase();
    var list = db.sales.slice().reverse().filter(function (s) {
      if (!q) return true;
      return (s.number || '').toLowerCase().indexOf(q) >= 0 ||
             (s.clientName || '').toLowerCase().indexOf(q) >= 0 ||
             saleItemsText(s).toLowerCase().indexOf(q) >= 0;
    });
    $('sales-history-body').innerHTML = list.length ? list.map(function (s) {
      return '<tr>' +
        '<td><strong class="ltr">' + esc(s.number) + '</strong></td>' +
        '<td class="ltr">' + esc(s.date) + '</td>' +
        '<td><strong>' + esc(saleItemsText(s)) + '</strong></td>' +
        '<td>' + esc(s.clientName) + '</td>' +
        '<td>' + esc(fmt(s.total)) + '</td>' +
        '<td>' + esc(fmt(s.paid)) + '</td>' +
        '<td>' + (s.remain > 0 ? '<span class="badge badge-danger">' + esc(fmt(s.remain)) + '</span>' : '<span class="badge badge-ok">خالص</span>') + '</td>' +
        '<td class="flex-gap">' +
          '<button type="button" class="btn btn-sm btn-outline" data-view-receipt="' + esc(s.id) + '">إيصال</button>' +
          '<button type="button" class="btn btn-sm btn-danger" data-del-sale="' + esc(s.id) + '">حذف</button>' +
        '</td>' +
      '</tr>';
    }).join('') : '<tr><td colspan="8" class="empty-row">لا توجد فواتير مبيعات</td></tr>';
  }

  function openReceipt(sale) {
    var st = db.settings;
    var itemsHtml = (sale.items || []).map(function (it) {
      return '<div class="receipt-line"><span>' + esc(it.name) + ' × ' + esc(it.qty) + '</span><strong>' + esc(fmt(it.price * it.qty)) + '</strong></div>';
    }).join('');
    $('receipt-content').innerHTML =
      '<div class="receipt-center">' +
        '<strong>' + esc(st.storeName || 'DZ Commerce PRO') + '</strong>' +
        '<div>' + esc(st.address || '') + ' | ' + esc(st.phone || '') + '</div>' +
      '</div>' +
      '<div class="receipt-hr"></div>' +
      '<div class="receipt-line"><span>رقم الفاتورة</span><strong class="ltr">' + esc(sale.number) + '</strong></div>' +
      '<div class="receipt-line"><span>التاريخ</span><span class="ltr">' + esc(sale.date) + '</span></div>' +
      '<div class="receipt-line"><span>العميل</span><span>' + esc(sale.clientName) + '</span></div>' +
      '<div class="receipt-hr"></div>' +
      itemsHtml +
      '<div class="receipt-hr"></div>' +
      '<div class="receipt-line"><span>المجموع الفرعي</span><span>' + esc(fmt(sale.subtotal)) + '</span></div>' +
      '<div class="receipt-line"><span>الخصم</span><span>' + esc(fmt(sale.discount)) + '</span></div>' +
      '<div class="receipt-line"><strong>الإجمالي النهائي</strong><strong>' + esc(fmt(sale.total)) + '</strong></div>' +
      '<div class="receipt-line"><span>المدفوع</span><span>' + esc(fmt(sale.paid)) + '</span></div>' +
      '<div class="receipt-line"><span>المتبقي</span><span>' + esc(fmt(sale.remain)) + '</span></div>' +
      '<div class="receipt-hr"></div>' +
      '<div class="receipt-center">' + esc(st.footer || 'شكراً لزيارتكم') + '</div>';
    $('modal-receipt').classList.remove('hidden');
  }

  // ===== 3. PURCHASES =====
  function renderPurchaseSelectors() {
    $('pur-supplier').innerHTML = db.suppliers.map(function (s) {
      return '<option value="' + esc(s.id) + '">' + esc(s.name) + '</option>';
    }).join('');
    $('pur-product').innerHTML = db.products.map(function (p) {
      return '<option value="' + esc(p.id) + '">' + esc(p.name) + ' (' + esc(p.size || '—') + ' / ' + esc(p.color || '—') + ')</option>';
    }).join('');
    var prod = db.products.find(function (p) { return p.id === $('pur-product').value; });
    if (prod) $('pur-cost').value = prod.cost || 0;
    updatePurchasePreview();
  }

  function updatePurchasePreview() {
    var qty = Math.max(0, Number($('pur-qty').value || 0));
    var cost = Math.max(0, Number($('pur-cost').value || 0));
    $('pur-total-preview').value = fmt(qty * cost);
  }

  function savePurchase() {
    var supId = $('pur-supplier').value;
    var prodId = $('pur-product').value;
    var sup = db.suppliers.find(function (s) { return s.id === supId; }) || db.suppliers[0];
    var prod = db.products.find(function (p) { return p.id === prodId; });
    if (!prod) return toast('اختر منتجاً أولاً');
    var qty = Math.max(1, Number($('pur-qty').value || 0));
    var cost = Math.max(0, Number($('pur-cost').value || 0));
    var total = qty * cost;
    var rawPaid = $('pur-paid').value;
    var paid = rawPaid === '' ? total : Math.max(0, Math.min(total, Number(rawPaid)));
    var remain = Math.max(0, total - paid);

    prod.qty = Number(prod.qty || 0) + qty;
    prod.cost = cost;
    if (remain > 0 && sup && !sup.isDefault) {
      sup.debt = Number(sup.debt || 0) + remain;
    }

    db.seq.purchase = (db.seq.purchase || 1) + 1;
    db.purchases.push({
      id: uid('pur'),
      number: 'ACH-' + String(db.seq.purchase).padStart(4, '0'),
      date: todayIso(),
      supplierId: sup ? sup.id : 's_walk',
      supplierName: sup ? sup.name : 'مورد عابر (نقدي)',
      productId: prod.id,
      productName: prod.name,
      qty: qty,
      cost: cost,
      total: total,
      paid: paid,
      remain: remain,
      note: ($('pur-note').value || '').trim()
    });
    saveDb();
    $('pur-qty').value = '1';
    $('pur-paid').value = '';
    $('pur-note').value = '';
    updatePurchasePreview();
    renderPurchasesHistory();
    toast('تم حفظ الشراء وتحديث المخزون');
  }

  function renderPurchasesHistory() {
    var q = ($('pur-history-search').value || '').trim().toLowerCase();
    var list = db.purchases.slice().reverse().filter(function (p) {
      if (!q) return true;
      return (p.number || '').toLowerCase().indexOf(q) >= 0 ||
             (p.productName || '').toLowerCase().indexOf(q) >= 0 ||
             (p.supplierName || '').toLowerCase().indexOf(q) >= 0;
    });
    $('pur-history-body').innerHTML = list.length ? list.map(function (p) {
      return '<tr>' +
        '<td><strong class="ltr">' + esc(p.number) + '</strong></td>' +
        '<td class="ltr">' + esc(p.date) + '</td>' +
        '<td><strong>' + esc(p.productName) + '</strong></td>' +
        '<td>' + esc(p.supplierName) + '</td>' +
        '<td>' + esc(p.qty) + '</td>' +
        '<td>' + esc(fmt(p.total)) + '</td>' +
        '<td>' + esc(fmt(p.paid)) + '</td>' +
        '<td><button type="button" class="btn btn-sm btn-danger" data-del-pur="' + esc(p.id) + '">حذف</button></td>' +
      '</tr>';
    }).join('') : '<tr><td colspan="8" class="empty-row">لا توجد فواتير مشتريات</td></tr>';
  }

  // ===== 4. STOCK =====
  function renderStock() {
    var q = ($('stock-search').value || '').trim().toLowerCase();
    var flt = $('stock-filter').value;
    var list = db.products.filter(function (p) {
      if (flt === 'low' && Number(p.qty) > Number(p.minQty || 0)) return false;
      if (flt === 'out' && Number(p.qty) > 0) return false;
      if (!q) return true;
      return (p.name || '').toLowerCase().indexOf(q) >= 0 || (p.barcode || '').toLowerCase().indexOf(q) >= 0;
    });
    $('stock-body').innerHTML = list.length ? list.map(function (p) {
      var bc = Number(p.qty) <= 0 ? 'badge-danger' : (Number(p.qty) <= Number(p.minQty || 0) ? 'badge-warn' : 'badge-ok');
      return '<tr>' +
        '<td><strong>' + esc(p.name) + '</strong><div class="card-sub ltr">' + esc(p.barcode || '') + '</div></td>' +
        '<td>' + esc(p.category || 'عام') + '</td>' +
        '<td>' + esc((p.size || '—') + ' / ' + (p.color || '—')) + '</td>' +
        '<td>' + esc(fmt(p.cost)) + '</td>' +
        '<td><strong>' + esc(fmt(p.price)) + '</strong></td>' +
        '<td><span class="badge ' + bc + '">' + esc(p.qty) + '</span></td>' +
        '<td class="flex-gap">' +
          '<button type="button" class="btn btn-sm btn-outline" data-edit-prod="' + esc(p.id) + '">تعديل</button>' +
          '<button type="button" class="btn btn-sm btn-danger" data-del-prod="' + esc(p.id) + '">حذف</button>' +
        '</td>' +
      '</tr>';
    }).join('') : '<tr><td colspan="7" class="empty-row">لا توجد منتجات</td></tr>';
  }

  function openProductModal(prod) {
    editingProdId = prod ? prod.id : null;
    $('modal-prod-title').textContent = prod ? 'تعديل منتج' : 'إضافة منتج جديد';
    $('mp-name').value = prod ? prod.name : '';
    $('mp-cat').value = prod ? (prod.category || '') : 'ملابس';
    $('mp-barcode').value = prod ? (prod.barcode || '') : '';
    $('mp-size').value = prod ? (prod.size || '') : '';
    $('mp-color').value = prod ? (prod.color || '') : '';
    $('mp-cost').value = prod ? prod.cost : 0;
    $('mp-price').value = prod ? prod.price : 0;
    $('mp-qty').value = prod ? prod.qty : 0;
    $('mp-min').value = prod ? (prod.minQty || 3) : 3;
    $('modal-product').classList.remove('hidden');
  }

  function saveProductModal() {
    var name = ($('mp-name').value || '').trim();
    if (!name) return toast('اكتب اسم المنتج');
    var data = {
      name: name,
      category: ($('mp-cat').value || 'عام').trim(),
      barcode: ($('mp-barcode').value || '').trim(),
      size: ($('mp-size').value || '').trim(),
      color: ($('mp-color').value || '').trim(),
      cost: Math.max(0, Number($('mp-cost').value || 0)),
      price: Math.max(0, Number($('mp-price').value || 0)),
      qty: Math.max(0, Number($('mp-qty').value || 0)),
      minQty: Math.max(0, Number($('mp-min').value || 0))
    };
    if (editingProdId) {
      var prod = db.products.find(function (p) { return p.id === editingProdId; });
      if (prod) Object.assign(prod, data);
      toast('تم تحديث المنتج');
    } else {
      data.id = uid('p');
      db.products.push(data);
      toast('تمت إضافة المنتج');
    }
    saveDb();
    $('modal-product').classList.add('hidden');
    renderStock();
    renderPurchaseSelectors();
    renderPosProducts();
  }

  // ===== 5. CLIENTS =====
  function renderClients() {
    var list = db.clients.filter(function (c) { return !c.isDefault; });
    $('clients-body').innerHTML = list.length ? list.map(function (c) {
      return '<tr>' +
        '<td><strong>' + esc(c.name) + '</strong></td>' +
        '<td class="ltr">' + esc(c.phone || '—') + '</td>' +
        '<td>' + (c.debt > 0 ? '<span class="badge badge-danger">' + esc(fmt(c.debt)) + '</span>' : '<span class="badge badge-ok">0 دج</span>') + '</td>' +
        '<td class="flex-gap">' +
          '<button type="button" class="btn btn-sm btn-ok" data-pay-client="' + esc(c.id) + '">تحصيل</button>' +
          '<button type="button" class="btn btn-sm btn-danger" data-del-client="' + esc(c.id) + '">حذف</button>' +
        '</td>' +
      '</tr>';
    }).join('') : '<tr><td colspan="4" class="empty-row">لا يوجد عملاء مسجلون</td></tr>';
  }

  // ===== 6. SUPPLIERS =====
  function renderSuppliers() {
    var list = db.suppliers.filter(function (s) { return !s.isDefault; });
    $('suppliers-body').innerHTML = list.length ? list.map(function (s) {
      return '<tr>' +
        '<td><strong>' + esc(s.name) + '</strong></td>' +
        '<td class="ltr">' + esc(s.phone || '—') + '</td>' +
        '<td>' + (s.debt > 0 ? '<span class="badge badge-warn">' + esc(fmt(s.debt)) + '</span>' : '<span class="badge badge-ok">0 دج</span>') + '</td>' +
        '<td class="flex-gap">' +
          '<button type="button" class="btn btn-sm btn-ok" data-pay-sup="' + esc(s.id) + '">دفع</button>' +
          '<button type="button" class="btn btn-sm btn-danger" data-del-sup="' + esc(s.id) + '">حذف</button>' +
        '</td>' +
      '</tr>';
    }).join('') : '<tr><td colspan="4" class="empty-row">لا يوجد موردون مسجلون</td></tr>';
  }

  function openPaymentModal(type, id) {
    var entity = (type === 'client' ? db.clients : db.suppliers).find(function (x) { return x.id === id; });
    if (!entity) return;
    activePayment = { type: type, id: id };
    $('modal-pay-title').textContent = type === 'client' ? ('تحصيل من: ' + entity.name) : ('دفع للمورد: ' + entity.name);
    $('modal-pay-label').textContent = type === 'client' ? 'الدين الحالي على العميل' : 'المستحق الحالي للمورد';
    $('modal-pay-balance').textContent = fmt(entity.debt || 0);
    $('modal-pay-amount').value = entity.debt > 0 ? entity.debt : '';
    $('modal-payment').classList.remove('hidden');
  }

  // ===== 7. EXPENSES =====
  function renderExpenses() {
    var list = db.expenses.slice().reverse();
    $('expenses-body').innerHTML = list.length ? list.map(function (e) {
      return '<tr>' +
        '<td class="ltr">' + esc(e.date) + '</td>' +
        '<td><span class="badge badge-navy">' + esc(e.category) + '</span></td>' +
        '<td>' + esc(e.note || '—') + '</td>' +
        '<td><strong>' + esc(fmt(e.amount)) + '</strong></td>' +
        '<td><button type="button" class="btn btn-sm btn-danger" data-del-exp="' + esc(e.id) + '">حذف</button></td>' +
      '</tr>';
    }).join('') : '<tr><td colspan="5" class="empty-row">لا توجد مصاريف مسجلة</td></tr>';
  }

  // ===== 8. REPORTS =====
  function inRange(dateStr, range) {
    if (range === 'all') return true;
    var t = new Date(todayIso() + 'T00:00:00').getTime();
    var d = new Date((dateStr || todayIso()) + 'T00:00:00').getTime();
    var diffDays = (t - d) / 86400000;
    if (range === 'today') return dateStr === todayIso();
    if (range === 'week') return diffDays >= 0 && diffDays <= 7;
    if (range === 'month') return diffDays >= 0 && diffDays <= 30;
    return true;
  }

  function renderReports() {
    var range = $('rep-range').value;
    var salesTotal = 0, cogs = 0, purTotal = 0, expTotal = 0;
    var prodMap = {};

    db.sales.forEach(function (s) {
      if (!inRange(s.date, range)) return;
      salesTotal += Number(s.total || 0);
      (s.items || []).forEach(function (it) {
        cogs += Number(it.cost || 0) * Number(it.qty || 0);
        prodMap[it.name] = (prodMap[it.name] || 0) + Number(it.qty || 0);
      });
    });
    db.purchases.forEach(function (p) { if (inRange(p.date, range)) purTotal += Number(p.total || 0); });
    db.expenses.forEach(function (e) { if (inRange(e.date, range)) expTotal += Number(e.amount || 0); });

    var gross = salesTotal - cogs;
    var net = gross - expTotal;
    var cDebt = db.clients.reduce(function (a, c) { return a + Number(c.debt || 0); }, 0);
    var sDebt = db.suppliers.reduce(function (a, s) { return a + Number(s.debt || 0); }, 0);

    $('rep-sales').textContent = fmt(salesTotal);
    $('rep-gross').textContent = fmt(gross);
    $('rep-expenses').textContent = fmt(expTotal);
    $('rep-net').textContent = fmt(net);
    $('rep-purchases').textContent = fmt(purTotal);
    $('rep-cogs').textContent = fmt(cogs);
    $('rep-c-debt').textContent = fmt(cDebt);
    $('rep-s-debt').textContent = fmt(sDebt);

    var top = Object.keys(prodMap).map(function (k) { return { name: k, qty: prodMap[k] }; })
      .sort(function (a, b) { return b.qty - a.qty; }).slice(0, 6);
    var maxQ = top.length ? top[0].qty : 1;
    $('rep-top-products').innerHTML = top.length ? top.map(function (it) {
      var pct = Math.max(8, Math.round((it.qty / maxQ) * 100));
      return '<div class="mb-8">' +
        '<div class="sum-line"><strong>' + esc(it.name) + '</strong><span>' + esc(it.qty) + ' قطعة</span></div>' +
        '<div class="bar-track"><div class="bar-fill" data-pct="' + pct + '"></div></div>' +
      '</div>';
    }).join('') : '<div class="empty-row">لا توجد مبيعات في هذه الفترة</div>';

    var bars = document.querySelectorAll('#rep-top-products .bar-fill');
    for (var i = 0; i < bars.length; i++) {
      bars[i].style.width = bars[i].getAttribute('data-pct') + '%';
    }
  }

  // ===== 9. SETTINGS =====
  function renderSettings() {
    $('set-store-name').value = db.settings.storeName || '';
    $('set-store-phone').value = db.settings.phone || '';
    $('set-store-addr').value = db.settings.address || '';
    $('set-inv-prefix').value = db.settings.invPrefix || 'FAC-';
    $('set-footer').value = db.settings.footer || '';
  }

  // ===== 10. BACKUP =====
  function renderBackup() {
    $('bk-products').textContent = String(db.products.length);
    $('bk-sales').textContent = String(db.sales.length);
    $('bk-purchases').textContent = String(db.purchases.length);
    $('bk-parties').textContent = (db.clients.length - 1) + ' / ' + (db.suppliers.length - 1);
    $('bk-last').textContent = db.lastBackup || 'لا توجد بعد';
  }

  function exportBackup() {
    db.lastBackup = todayIso();
    saveDb();
    var blob = new Blob([JSON.stringify(db, null, 2)], { type: 'application/json' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'DZ-Commerce-PRO-Backup-' + todayIso() + '.json';
    document.body.appendChild(a);
    a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 400);
    renderBackup();
    toast('تم تصدير النسخة الاحتياطية');
  }

  // ===== 11. ABOUT =====
  function renderAbout() {
    var hwid = getHardwareId();
    var lic = getActiveLicense();
    $('about-hwid').textContent = hwid;
    if (lic.valid) {
      var rem = calcRemaining(lic.expiresAt);
      $('about-lic-status').textContent = 'مفعّل';
      $('about-lic-expiry').textContent = rem.expiryLabel;
      $('about-lic-remaining').textContent = rem.remainingLabel;
      $('about-lic-key').textContent = lic.key;
    } else {
      $('about-lic-status').textContent = 'غير مفعّل';
      $('about-lic-expiry').textContent = '—';
      $('about-lic-remaining').textContent = '—';
      $('about-lic-key').textContent = '—';
    }
  }

  function copyText(txt) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt).then(function () { toast('تم النسخ'); }).catch(function () { toast(txt); });
    } else {
      toast('انسخ المعرّف: ' + txt);
    }
  }

  // ===== Event Binding =====
  function bindEvents() {
    $('btn-open-drawer').addEventListener('click', openDrawer);
    $('btn-close-drawer').addEventListener('click', closeDrawer);
    $('drawer-backdrop').addEventListener('click', closeDrawer);
    $('bnav-more').addEventListener('click', openDrawer);

    document.addEventListener('click', function (ev) {
      var t = ev.target.closest('button');
      if (!t) return;

      var page = t.getAttribute('data-page');
      if (page) return showPage(page);

      var jump = t.getAttribute('data-jump');
      if (jump) {
        var jp = jump.split(':');
        return showPage(jp[0], jp[1]);
      }

      var tg = t.getAttribute('data-tab-group');
      if (tg) return switchTab(tg, t.getAttribute('data-tab'));

      var closeM = t.getAttribute('data-close-modal');
      if (closeM) return $(closeM).classList.add('hidden');

      var addC = t.getAttribute('data-add-cart');
      if (addC) return addToCart(addC);

      var inc = t.getAttribute('data-cart-inc');
      if (inc) { return addToCart(inc); }

      var dec = t.getAttribute('data-cart-dec');
      if (dec) {
        var item = cart.find(function (x) { return x.productId === dec; });
        if (item) {
          item.qty -= 1;
          if (item.qty <= 0) cart = cart.filter(function (x) { return x.productId !== dec; });
          renderCart();
        }
        return;
      }

      var recId = t.getAttribute('data-view-receipt');
      if (recId) {
        var s = db.sales.find(function (x) { return x.id === recId; });
        if (s) openReceipt(s);
        return;
      }

      var delSale = t.getAttribute('data-del-sale');
      if (delSale) {
        if (!confirm('حذف هذه الفاتورة وإرجاع الكميات للمخزون؟')) return;
        var sObj = db.sales.find(function (x) { return x.id === delSale; });
        if (sObj) {
          (sObj.items || []).forEach(function (it) {
            var p = db.products.find(function (x) { return x.id === it.productId; });
            if (p) p.qty = Number(p.qty || 0) + Number(it.qty || 0);
          });
          if (sObj.remain > 0) {
            var cl = db.clients.find(function (c) { return c.id === sObj.clientId; });
            if (cl && !cl.isDefault) cl.debt = Math.max(0, Number(cl.debt || 0) - Number(sObj.remain || 0));
          }
          db.sales = db.sales.filter(function (x) { return x.id !== delSale; });
          saveDb();
          renderSalesHistory();
          toast('تم حذف الفاتورة');
        }
        return;
      }

      var delPur = t.getAttribute('data-del-pur');
      if (delPur) {
        if (!confirm('حذف فاتورة الشراء هذه؟')) return;
        var pObj = db.purchases.find(function (x) { return x.id === delPur; });
        if (pObj) {
          var pr = db.products.find(function (x) { return x.id === pObj.productId; });
          if (pr) pr.qty = Math.max(0, Number(pr.qty || 0) - Number(pObj.qty || 0));
          db.purchases = db.purchases.filter(function (x) { return x.id !== delPur; });
          saveDb();
          renderPurchasesHistory();
          toast('تم حذف فاتورة الشراء');
        }
        return;
      }

      var editP = t.getAttribute('data-edit-prod');
      if (editP) {
        var prod = db.products.find(function (x) { return x.id === editP; });
        if (prod) openProductModal(prod);
        return;
      }

      var delP = t.getAttribute('data-del-prod');
      if (delP) {
        if (!confirm('حذف هذا المنتج نهائياً؟')) return;
        db.products = db.products.filter(function (x) { return x.id !== delP; });
        saveDb();
        renderStock();
        toast('تم حذف المنتج');
        return;
      }

      var payC = t.getAttribute('data-pay-client');
      if (payC) return openPaymentModal('client', payC);

      var delC = t.getAttribute('data-del-client');
      if (delC) {
        if (!confirm('حذف هذا العميل؟')) return;
        db.clients = db.clients.filter(function (x) { return x.id !== delC; });
        saveDb();
        renderClients();
        toast('تم حذف العميل');
        return;
      }

      var payS = t.getAttribute('data-pay-sup');
      if (payS) return openPaymentModal('supplier', payS);

      var delS = t.getAttribute('data-del-sup');
      if (delS) {
        if (!confirm('حذف هذا المورد؟')) return;
        db.suppliers = db.suppliers.filter(function (x) { return x.id !== delS; });
        saveDb();
        renderSuppliers();
        toast('تم حذف المورد');
        return;
      }

      var delE = t.getAttribute('data-del-exp');
      if (delE) {
        db.expenses = db.expenses.filter(function (x) { return x.id !== delE; });
        saveDb();
        renderExpenses();
        toast('تم حذف المصروف');
      }
    });

    // License activation
    $('btn-copy-hwid').addEventListener('click', function () { copyText(getHardwareId()); });
    $('btn-about-copy-hwid').addEventListener('click', function () { copyText(getHardwareId()); });
    $('btn-activate').addEventListener('click', function () {
      var res = verifyKey($('license-key-input').value, getHardwareId());
      if (!res.valid) {
        $('lock-error').textContent = res.reason;
        $('lock-error').classList.remove('hidden');
        return;
      }
      localStorage.setItem(LIC_KEY, res.key);
      $('lock-error').classList.add('hidden');
      $('license-key-input').value = '';
      if (updateLicenseUi()) {
        renderPage('home');
        toast('تم تفعيل البرنامج بنجاح');
      }
    });
    $('btn-change-license').addEventListener('click', function () {
      if (!confirm('هل تريد إدخال مفتاح تفعيل جديد؟')) return;
      $('lock-screen').classList.remove('hidden');
      $('app-shell').classList.add('hidden');
    });

    // POS listeners
    $('pos-search').addEventListener('input', renderPosProducts);
    $('pos-discount').addEventListener('input', renderCart);
    $('pos-paid').addEventListener('input', renderCart);
    $('btn-clear-cart').addEventListener('click', function () { cart = []; renderCart(); });
    $('btn-complete-sale').addEventListener('click', completeSale);
    $('sales-history-search').addEventListener('input', renderSalesHistory);
    $('btn-print-receipt').addEventListener('click', function () { window.print(); });

    // Purchases listeners
    $('pur-product').addEventListener('change', function () {
      var prod = db.products.find(function (p) { return p.id === $('pur-product').value; });
      if (prod) $('pur-cost').value = prod.cost || 0;
      updatePurchasePreview();
    });
    $('pur-qty').addEventListener('input', updatePurchasePreview);
    $('pur-cost').addEventListener('input', updatePurchasePreview);
    $('btn-save-purchase').addEventListener('click', savePurchase);
    $('btn-quick-new-prod').addEventListener('click', function () { openProductModal(null); });
    $('pur-history-search').addEventListener('input', renderPurchasesHistory);

    // Stock listeners
    $('btn-add-product').addEventListener('click', function () { openProductModal(null); });
    $('btn-save-prod').addEventListener('click', saveProductModal);
    $('stock-search').addEventListener('input', renderStock);
    $('stock-filter').addEventListener('change', renderStock);

    // Clients / Suppliers / Expenses
    $('btn-add-client').addEventListener('click', function () {
      var name = ($('cli-name').value || '').trim();
      if (!name) return toast('اكتب اسم العميل');
      db.clients.push({ id: uid('c'), name: name, phone: ($('cli-phone').value || '').trim(), debt: 0 });
      saveDb();
      $('cli-name').value = '';
      $('cli-phone').value = '';
      renderClients();
      toast('تمت إضافة العميل');
    });
    $('btn-add-supplier').addEventListener('click', function () {
      var name = ($('sup-name').value || '').trim();
      if (!name) return toast('اكتب اسم المورد');
      db.suppliers.push({ id: uid('s'), name: name, phone: ($('sup-phone').value || '').trim(), debt: 0 });
      saveDb();
      $('sup-name').value = '';
      $('sup-phone').value = '';
      renderSuppliers();
      toast('تمت إضافة المورد');
    });
    $('btn-confirm-pay').addEventListener('click', function () {
      if (!activePayment) return;
      var amt = Math.max(0, Number($('modal-pay-amount').value || 0));
      if (amt <= 0) return toast('أدخل مبلغاً صحيحاً');
      var list = activePayment.type === 'client' ? db.clients : db.suppliers;
      var ent = list.find(function (x) { return x.id === activePayment.id; });
      if (ent) ent.debt = Math.max(0, Number(ent.debt || 0) - amt);
      saveDb();
      $('modal-payment').classList.add('hidden');
      if (activePayment.type === 'client') renderClients(); else renderSuppliers();
      toast('تم تسجيل الدفعة');
    });
    $('btn-add-expense').addEventListener('click', function () {
      var amt = Math.max(0, Number($('exp-amount').value || 0));
      if (amt <= 0) return toast('أدخل مبلغ المصروف');
      db.expenses.push({
        id: uid('exp'),
        date: todayIso(),
        category: $('exp-cat').value,
        note: ($('exp-note').value || '').trim(),
        amount: amt
      });
      saveDb();
      $('exp-amount').value = '';
      $('exp-note').value = '';
      renderExpenses();
      toast('تم حفظ المصروف');
    });

    // Reports / Settings / Backup
    $('rep-range').addEventListener('change', renderReports);
    $('btn-save-settings').addEventListener('click', function () {
      db.settings = {
        storeName: ($('set-store-name').value || 'DZ Commerce PRO').trim(),
        phone: ($('set-store-phone').value || '').trim(),
        address: ($('set-store-addr').value || '').trim(),
        invPrefix: ($('set-inv-prefix').value || 'FAC-').trim(),
        footer: ($('set-footer').value || '').trim()
      };
      saveDb();
      $('topbar-store-name').textContent = db.settings.storeName;
      toast('تم حفظ الإعدادات');
    });
    $('btn-export-backup').addEventListener('click', exportBackup);
    $('btn-import-backup').addEventListener('click', function () { $('import-file-input').click(); });
    $('import-file-input').addEventListener('change', function (ev) {
      var file = ev.target.files && ev.target.files[0];
      if (!file) return;
      var reader = new FileReader();
      reader.onload = function () {
        try {
          var parsed = JSON.parse(reader.result);
          if (!parsed || !Array.isArray(parsed.products)) throw new Error('bad');
          db = parsed;
          saveDb();
          renderBackup();
          toast('تمت استعادة النسخة الاحتياطية');
        } catch (e) {
          toast('ملف النسخة الاحتياطية غير صالح');
        }
      };
      reader.readAsText(file);
      ev.target.value = '';
    });
    $('btn-reset-db').addEventListener('click', function () {
      if (!confirm('سيتم حذف جميع البيانات وإعادة ضبط المصنع. متأكد؟')) return;
      db = defaultDb();
      saveDb();
      renderBackup();
      toast('تمت إعادة ضبط المصنع');
    });
  }

  // ===== Init =====
  function init() {
    loadDb();
    bindEvents();
    if (updateLicenseUi()) renderHome();
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('./sw.js').catch(function () {});
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
