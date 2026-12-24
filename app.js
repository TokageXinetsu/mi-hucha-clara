(function () {
  'use strict';

  /* ========================================================================
     CONSTANTES Y CATEGORÍAS EN ESPAÑOL COTIDIANO
     ======================================================================== */
  var STORAGE_KEY = 'mi_hucha_clara_v1';

  var EXPENSE_CATEGORIES = [
    { id: 'supermercado', name: 'Supermercado', emoji: '🛒' },
    { id: 'casa',         name: 'Casa y facturas', emoji: '🏠' },
    { id: 'cafes',        name: 'Cafés y bares', emoji: '☕' },
    { id: 'salud',        name: 'Farmacia y salud', emoji: '💊' },
    { id: 'transporte',   name: 'Transporte', emoji: '🚌' },
    { id: 'ropa',         name: 'Ropa y hogar', emoji: '👗' },
    { id: 'ocio',         name: 'Ocio y salidas', emoji: '🎉' },
    { id: 'regalos',      name: 'Regalos y caprichos', emoji: '🎁' },
    { id: 'otros',        name: 'Otros gastos', emoji: '📦' }
  ];

  var INCOME_CATEGORIES = [
    { id: 'pension',      name: 'Pensión o sueldo', emoji: '💼' },
    { id: 'ayuda',        name: 'Regalo o ayuda', emoji: '🎁' },
    { id: 'devolucion',   name: 'Devolución', emoji: '🔄' },
    { id: 'otro_ingreso', name: 'Otro ingreso', emoji: '💶' }
  ];

  var ALL_CATEGORIES = EXPENSE_CATEGORIES.concat(INCOME_CATEGORIES);

  var MONTH_NAMES = [
    'Enero', 'Febrero', 'Marzo', 'Abril', 'Mayo', 'Junio',
    'Julio', 'Agosto', 'Septiembre', 'Octubre', 'Noviembre', 'Diciembre'
  ];

  var WEEKDAY_NAMES = [
    'Domingo', 'Lunes', 'Martes', 'Miércoles', 'Jueves', 'Viernes', 'Sábado'
  ];

  /* ========================================================================
     UTILIDADES DE SEGURIDAD (XSS + SHA-256 EN JS PURO PARA FILE://)
     ======================================================================== */
  function escapeHtml(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  /* SHA-256 en JavaScript puro para que el PIN funcione 100 % offline y en file:// */
  function sha256Hex(ascii) {
    function rightRotate(value, amount) {
      return (value >>> amount) | (value << (32 - amount));
    }

    var utf8 = unescape(encodeURIComponent(String(ascii)));
    var mathPow = Math.pow;
    var maxWord = mathPow(2, 32);
    var i, j;
    var result = '';
    var words = [];
    var bitLength = utf8.length * 8;

    var hash = [];
    var k = [];
    var primeCounter = 0;
    var isComposite = {};

    for (var candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (i = 0; i < 313; i += candidate) {
          isComposite[i] = candidate;
        }
        hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
      }
    }

    utf8 += '\x80';
    while ((utf8.length % 64) - 56) utf8 += '\x00';
    for (i = 0; i < utf8.length; i++) {
      j = utf8.charCodeAt(i);
      words[i >> 2] |= j << (((3 - i) % 4) * 8);
    }
    words[words.length] = (bitLength / maxWord) | 0;
    words[words.length] = bitLength;

    for (j = 0; j < words.length;) {
      var w = words.slice(j, (j += 16));
      var oldHash = hash.slice(0);
      hash = hash.slice(0, 8);

      for (i = 0; i < 64; i++) {
        var w15 = w[i - 15], w2 = w[i - 2];
        var a = hash[0], e = hash[4];
        var temp1 = hash[7]
          + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25))
          + ((e & hash[5]) ^ ((~e) & hash[6]))
          + k[i]
          + (w[i] = (i < 16) ? w[i] : (
            w[i - 16]
            + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3))
            + w[i - 7]
            + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))
          ) | 0);
        var temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22))
          + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));

        hash = [(temp1 + temp2) | 0].concat(hash);
        hash[4] = (hash[4] + temp1) | 0;
      }

      for (i = 0; i < 8; i++) {
        hash[i] = (hash[i] + oldHash[i]) | 0;
      }
    }

    for (i = 0; i < 8; i++) {
      for (j = 3; j + 1; j--) {
        var b = (hash[i] >> (j * 8)) & 255;
        result += ((b < 16) ? '0' : '') + b.toString(16);
      }
    }
    return result;
  }

  function randomId(prefix) {
    return (prefix || 'id') + '_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2, 8);
  }

  function hashPin(pin, salt) {
    return sha256Hex('MiHuchaClara::' + salt + '::' + pin);
  }

  /* ========================================================================
     UTILIDADES DE EUROS Y FECHAS (ESPAÑA, SIN ERRORES DE ZONA HORARIA)
     ======================================================================== */
  function parseEuroToCents(raw) {
    if (raw == null) return null;
    var s = String(raw).trim().replace(/€/g, '').replace(/\s+/g, '');
    if (!s) return null;

    var hasComma = s.indexOf(',') !== -1;
    var hasDot = s.indexOf('.') !== -1;

    if (hasComma && hasDot) {
      if (s.lastIndexOf(',') > s.lastIndexOf('.')) {
        s = s.replace(/\./g, '').replace(',', '.');
      } else {
        s = s.replace(/,/g, '');
      }
    } else if (hasComma) {
      var partsC = s.split(',');
      if (partsC.length > 2) return null;
      s = s.replace(',', '.');
    } else if (hasDot) {
      /* En España "1.200" o "2.500" con 3 cifras tras el punto es separador de miles */
      if (/^\d{1,3}(\.\d{3})+$/.test(s)) {
        s = s.replace(/\./g, '');
      } else if ((s.match(/\./g) || []).length > 1) {
        return null;
      }
    }

    if (!/^\d+(\.\d{1,2})?$/.test(s)) return null;
    var num = Number(s);
    if (!isFinite(num) || num < 0 || num > 99999999) return null;
    return Math.round(num * 100);
  }

  function formatEuros(cents, options) {
    var opts = options || {};
    var n = Math.round(Number(cents) || 0);
    var neg = n < 0;
    var abs = Math.abs(n);
    var euros = Math.floor(abs / 100);
    var dec = abs % 100;
    var intStr = String(euros).replace(/\B(?=(\d{3})+(?!\d))/g, '.');
    var decStr = dec < 10 ? '0' + dec : String(dec);
    var sign = neg ? '−' : (opts.signed && abs > 0 ? '+' : '');
    return sign + intStr + ',' + decStr + ' €';
  }

  function centsToInput(cents) {
    var n = Math.round(Number(cents) || 0);
    if (n <= 0) return '';
    var euros = Math.floor(n / 100);
    var dec = n % 100;
    if (dec === 0) return String(euros);
    return String(euros) + ',' + (dec < 10 ? '0' + dec : String(dec));
  }

  function pad2(n) {
    return n < 10 ? '0' + n : String(n);
  }

  function dateToISO(d) {
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate());
  }

  function getTodayISO() {
    return dateToISO(new Date());
  }

  function getYesterdayISO() {
    var d = new Date();
    d.setDate(d.getDate() - 1);
    return dateToISO(d);
  }

  function getCurrentMonthKey() {
    var d = new Date();
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1);
  }

  function shiftMonthKey(monthKey, delta) {
    var parts = monthKey.split('-');
    var d = new Date(Number(parts[0]), Number(parts[1]) - 1 + delta, 1);
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1);
  }

  function getDaysInMonth(monthKey) {
    var parts = monthKey.split('-');
    return new Date(Number(parts[0]), Number(parts[1]), 0).getDate();
  }

  function formatMonthTitle(monthKey) {
    var parts = monthKey.split('-');
    var mIdx = Number(parts[1]) - 1;
    return (MONTH_NAMES[mIdx] || '') + ' ' + parts[0];
  }

  function formatDayGroupTitle(iso) {
    var parts = iso.split('-');
    var d = new Date(Number(parts[0]), Number(parts[1]) - 1, Number(parts[2]));
    var label = WEEKDAY_NAMES[d.getDay()] + ', ' + d.getDate() + ' de ' + MONTH_NAMES[d.getMonth()].toLowerCase();
    if (iso === getTodayISO()) return 'Hoy — ' + label;
    if (iso === getYesterdayISO()) return 'Ayer — ' + label;
    return label;
  }

  function formatShortDate(iso) {
    var parts = iso.split('-');
    return parts[2] + '/' + parts[1] + '/' + parts[0];
  }

  function getCategoryMeta(catId, type) {
    for (var i = 0; i < ALL_CATEGORIES.length; i++) {
      if (ALL_CATEGORIES[i].id === catId) return ALL_CATEGORIES[i];
    }
    return type === 'income'
      ? { id: 'otro_ingreso', name: 'Ingreso', emoji: '💶' }
      : { id: 'otros', name: 'Otros gastos', emoji: '📦' };
  }

  /* ========================================================================
     ESTADO DE LA APLICACIÓN Y PERSISTENCIA LOCAL
     ======================================================================== */
  function createEmptyState() {
    return {
      version: 1,
      isDemo: false,
      settings: {
        onboarded: false,
        userName: '',
        fontSize: 'normal',
        monthlyIncomeCents: 0,
        monthlySavingsGoalCents: 0,
        monthlyLimitCents: 0,
        pinEnabled: false,
        pinHash: '',
        pinSalt: '',
        pinHint: ''
      },
      categoryLimits: {},
      transactions: [],
      fixedBills: [],
      goals: [],
      wishes: [],
      wishSavedTotalCents: 0
    };
  }

  function sanitizeState(raw) {
    var base = createEmptyState();
    if (!raw || typeof raw !== 'object') return base;

    base.isDemo = Boolean(raw.isDemo);

    if (raw.settings && typeof raw.settings === 'object') {
      base.settings.onboarded = Boolean(raw.settings.onboarded);
      base.settings.userName = typeof raw.settings.userName === 'string' ? raw.settings.userName.slice(0, 40) : '';
      base.settings.fontSize = ['normal', 'large', 'xlarge'].indexOf(raw.settings.fontSize) !== -1
        ? raw.settings.fontSize : 'normal';
      base.settings.monthlyIncomeCents = Math.max(0, Math.round(Number(raw.settings.monthlyIncomeCents) || 0));
      base.settings.monthlySavingsGoalCents = Math.max(0, Math.round(Number(raw.settings.monthlySavingsGoalCents) || 0));
      base.settings.monthlyLimitCents = Math.max(0, Math.round(Number(raw.settings.monthlyLimitCents) || 0));
      base.settings.pinEnabled = Boolean(raw.settings.pinEnabled && raw.settings.pinHash && raw.settings.pinSalt);
      base.settings.pinHash = typeof raw.settings.pinHash === 'string' ? raw.settings.pinHash : '';
      base.settings.pinSalt = typeof raw.settings.pinSalt === 'string' ? raw.settings.pinSalt : '';
      base.settings.pinHint = typeof raw.settings.pinHint === 'string' ? raw.settings.pinHint.slice(0, 60) : '';
    }

    if (raw.categoryLimits && typeof raw.categoryLimits === 'object') {
      EXPENSE_CATEGORIES.forEach(function (c) {
        var val = Math.round(Number(raw.categoryLimits[c.id]) || 0);
        if (val > 0) base.categoryLimits[c.id] = val;
      });
    }

    if (Array.isArray(raw.transactions)) {
      base.transactions = raw.transactions.filter(function (t) {
        return t && (t.type === 'expense' || t.type === 'income') &&
          typeof t.date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(t.date) &&
          Number(t.amountCents) > 0;
      }).map(function (t) {
        return {
          id: typeof t.id === 'string' ? t.id : randomId('tx'),
          type: t.type,
          amountCents: Math.round(Number(t.amountCents)),
          category: typeof t.category === 'string' ? t.category : (t.type === 'income' ? 'otro_ingreso' : 'otros'),
          note: typeof t.note === 'string' ? t.note.slice(0, 80) : '',
          date: t.date,
          fixedBillId: typeof t.fixedBillId === 'string' ? t.fixedBillId : '',
          createdAt: Number(t.createdAt) || Date.now()
        };
      });
    }

    if (Array.isArray(raw.fixedBills)) {
      base.fixedBills = raw.fixedBills.filter(function (f) {
        return f && typeof f.name === 'string' && f.name.trim() && Number(f.amountCents) > 0;
      }).map(function (f) {
        return {
          id: typeof f.id === 'string' ? f.id : randomId('fix'),
          name: f.name.trim().slice(0, 60),
          amountCents: Math.round(Number(f.amountCents)),
          category: typeof f.category === 'string' ? f.category : 'casa'
        };
      });
    }

    if (Array.isArray(raw.goals)) {
      base.goals = raw.goals.filter(function (g) {
        return g && typeof g.name === 'string' && g.name.trim() && Number(g.targetCents) > 0;
      }).map(function (g) {
        return {
          id: typeof g.id === 'string' ? g.id : randomId('goal'),
          name: g.name.trim().slice(0, 50),
          emoji: typeof g.emoji === 'string' ? g.emoji.slice(0, 4) : '🐷',
          targetCents: Math.round(Number(g.targetCents)),
          savedCents: Math.max(0, Math.round(Number(g.savedCents) || 0))
        };
      });
    }

    if (Array.isArray(raw.wishes)) {
      base.wishes = raw.wishes.filter(function (w) {
        return w && typeof w.name === 'string' && w.name.trim() && Number(w.amountCents) > 0;
      }).map(function (w) {
        return {
          id: typeof w.id === 'string' ? w.id : randomId('wish'),
          name: w.name.trim().slice(0, 70),
          amountCents: Math.round(Number(w.amountCents)),
          createdAt: Number(w.createdAt) || Date.now()
        };
      });
    }

    base.wishSavedTotalCents = Math.max(0, Math.round(Number(raw.wishSavedTotalCents) || 0));
    return base;
  }

  function loadState() {
    try {
      var raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return createEmptyState();
      return sanitizeState(JSON.parse(raw));
    } catch (e) {
      return createEmptyState();
    }
  }

  function saveState() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch (e) {
      showToast('No se pudo guardar en este navegador (espacio lleno o modo privado).', false);
    }
  }

  var state = loadState();
  var currentView = 'inicio';
  var selectedMonth = getCurrentMonthKey();
  var filterType = 'all';
  var filterCategory = 'all';
  var filterSearch = '';

  /* Deshacer y Confirmación */
  var lastUndoSnapshot = null;
  var toastTimer = null;
  var confirmCallback = null;

  /* Estado del PIN */
  var pinLockInput = '';
  var pinSetupStep = 1;
  var pinSetupFirst = '';
  var pinSetupSecond = '';
  var hiddenAtTimestamp = 0;

  /* Instalación PWA en móvil (Samsung / Android) */
  var deferredInstallPrompt = null;
  var installBannerDismissed = false;

  function isStandaloneInstalled() {
    return (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) ||
      window.navigator.standalone === true;
  }

  function triggerMobileInstall() {
    if (!deferredInstallPrompt) return;
    deferredInstallPrompt.prompt();
    deferredInstallPrompt.userChoice.then(function (choice) {
      if (choice && choice.outcome === 'accepted') {
        showToast('📲 ¡Genial! Ya tienes el icono de Mi Hucha Clara en tu móvil.', false);
      }
      deferredInstallPrompt = null;
      updateInstallUI();
    }).catch(function () {
      deferredInstallPrompt = null;
      updateInstallUI();
    });
  }

  function updateInstallUI() {
    var banner = document.getElementById('install-banner');
    if (banner) {
      banner.hidden = isStandaloneInstalled() || installBannerDismissed || !deferredInstallPrompt;
    }
    if (currentView === 'ajustes') {
      renderInstallStatus();
    }
  }

  function renderInstallStatus() {
    var box = document.getElementById('install-status-box');
    if (!box) return;

    if (isStandaloneInstalled()) {
      box.innerHTML =
        '<div class="privacy-note" style="margin-bottom:0;">' +
          '<span aria-hidden="true">✅</span>' +
          '<span><strong>¡Ya la tienes instalada en tu móvil!</strong> Puedes abrirla siempre desde su icono verde en la pantalla principal, incluso sin internet.</span>' +
        '</div>';
      return;
    }

    var installBtnHtml = deferredInstallPrompt
      ? '<div style="margin-bottom:0.85rem;"><button type="button" class="btn btn-primary btn-xl" id="btn-settings-install-pwa" style="width:100%;">📲 Instalar ahora en este móvil</button></div>'
      : '';

    box.innerHTML =
      installBtnHtml +
      '<p class="muted">Pon un icono directo en la pantalla de inicio del móvil para abrirla como si fuera WhatsApp, sin entrar al navegador y <strong>sin gastar datos</strong>.</p>' +
      '<div class="install-box">' +
        '<strong>📱 En un móvil Samsung (Google Chrome):</strong>' +
        '<ol class="install-steps">' +
          '<li>Pulsa los <strong>tres puntitos (⋮)</strong> arriba a la derecha.</li>' +
          '<li>Toca <strong>«Añadir a pantalla de inicio»</strong> o <strong>«Instalar aplicación»</strong>.</li>' +
          '<li>Pulsa <strong>«Instalar»</strong> y aparecerá el icono de la hucha verde en tu pantalla.</li>' +
        '</ol>' +
      '</div>' +
      '<div class="install-box">' +
        '<strong>🌐 En Samsung Internet (navegador azul de Samsung):</strong>' +
        '<ol class="install-steps">' +
          '<li>Pulsa las <strong>tres rayitas (≡)</strong> abajo a la derecha.</li>' +
          '<li>Toca <strong>«Añadir página a» → «Pantalla de inicio»</strong> (o el icono de descarga con flecha).</li>' +
        '</ol>' +
      '</div>';
  }

  /* ========================================================================
     CÁLCULOS FINANCIEROS DEL MES
     ======================================================================== */
  function getEffectiveMonthlyLimitCents() {
    if (state.settings.monthlyLimitCents > 0) return state.settings.monthlyLimitCents;
    if (state.settings.monthlyIncomeCents > 0) {
      return Math.max(0, state.settings.monthlyIncomeCents - state.settings.monthlySavingsGoalCents);
    }
    return 0;
  }

  function getMonthTransactions(monthKey) {
    return state.transactions.filter(function (t) {
      return t.date.slice(0, 7) === monthKey;
    }).sort(function (a, b) {
      if (a.date !== b.date) return a.date < b.date ? 1 : -1;
      return (b.createdAt || 0) - (a.createdAt || 0);
    });
  }

  function getMonthStats(monthKey) {
    var list = getMonthTransactions(monthKey);
    var incomeCents = 0;
    var expenseCents = 0;
    var byCategory = {};
    var smallCount = 0;
    var smallTotalCents = 0;

    list.forEach(function (t) {
      if (t.type === 'income') {
        incomeCents += t.amountCents;
      } else {
        expenseCents += t.amountCents;
        byCategory[t.category] = (byCategory[t.category] || 0) + t.amountCents;
        if (t.amountCents <= 1200) {
          smallCount++;
          smallTotalCents += t.amountCents;
        }
      }
    });

    return {
      list: list,
      incomeCents: incomeCents,
      expenseCents: expenseCents,
      balanceCents: incomeCents - expenseCents,
      byCategory: byCategory,
      smallCount: smallCount,
      smallTotalCents: smallTotalCents
    };
  }

  function getPendingFixedBills(monthKey) {
    var monthTxs = getMonthTransactions(monthKey);
    var appliedIds = {};
    monthTxs.forEach(function (t) {
      if (t.fixedBillId) appliedIds[t.fixedBillId] = true;
    });
    return state.fixedBills.filter(function (fb) {
      return !appliedIds[fb.id];
    });
  }

  /* ========================================================================
     GENERADOR DE DATOS DE EJEMPLO REALISTAS (ESPAÑA, EN EUROS)
     ======================================================================== */
  function buildDemoState(preservePinSettings) {
    var demo = createEmptyState();
    demo.isDemo = true;
    demo.settings.onboarded = true;
    demo.settings.userName = 'Mamá';
    demo.settings.fontSize = state.settings.fontSize || 'normal';
    demo.settings.monthlyIncomeCents = 125000;
    demo.settings.monthlySavingsGoalCents = 25000;
    demo.settings.monthlyLimitCents = 100000;

    if (preservePinSettings) {
      demo.settings.pinEnabled = state.settings.pinEnabled;
      demo.settings.pinHash = state.settings.pinHash;
      demo.settings.pinSalt = state.settings.pinSalt;
      demo.settings.pinHint = state.settings.pinHint;
    }

    demo.categoryLimits = {
      supermercado: 30000,
      casa: 32000,
      cafes: 4500,
      ocio: 8000
    };

    var today = new Date();
    var y = today.getFullYear();
    var m = today.getMonth();
    var maxDay = today.getDate();

    function dayInMonth(targetDay) {
      var clamped = Math.max(1, Math.min(targetDay, maxDay));
      return dateToISO(new Date(y, m, clamped));
    }

    var prevKey = shiftMonthKey(getCurrentMonthKey(), -1);
    var prevParts = prevKey.split('-');
    function dayInPrev(dNum) {
      return prevParts[0] + '-' + prevParts[1] + '-' + pad2(Math.min(dNum, 28));
    }

    var fixLuz = { id: 'demo_fix_luz', name: 'Recibo de la luz', amountCents: 6850, category: 'casa' };
    var fixTel = { id: 'demo_fix_tel', name: 'Teléfono e internet', amountCents: 3800, category: 'casa' };
    var fixCom = { id: 'demo_fix_com', name: 'Comunidad de vecinos', amountCents: 5500, category: 'casa' };
    var fixAgua = { id: 'demo_fix_agua', name: 'Recibo del agua', amountCents: 2900, category: 'casa' };

    demo.fixedBills = [fixLuz, fixTel, fixCom, fixAgua];

    demo.transactions = [
      { id: randomId('tx'), type: 'income', amountCents: 125000, category: 'pension', note: 'Pensión mensual', date: dayInMonth(1), fixedBillId: '', createdAt: Date.now() - 10000 },
      { id: randomId('tx'), type: 'expense', amountCents: 6850, category: 'casa', note: 'Recibo de la luz', date: dayInMonth(2), fixedBillId: fixLuz.id, createdAt: Date.now() - 9500 },
      { id: randomId('tx'), type: 'expense', amountCents: 3800, category: 'casa', note: 'Teléfono e internet', date: dayInMonth(3), fixedBillId: fixTel.id, createdAt: Date.now() - 9000 },
      { id: randomId('tx'), type: 'expense', amountCents: 5500, category: 'casa', note: 'Comunidad de vecinos', date: dayInMonth(4), fixedBillId: fixCom.id, createdAt: Date.now() - 8500 },
      { id: randomId('tx'), type: 'expense', amountCents: 7420, category: 'supermercado', note: 'Compra grande en Mercadona', date: dayInMonth(5), fixedBillId: '', createdAt: Date.now() - 8000 },
      { id: randomId('tx'), type: 'expense', amountCents: 460, category: 'cafes', note: 'Café con tostada con vecina', date: dayInMonth(6), fixedBillId: '', createdAt: Date.now() - 7500 },
      { id: randomId('tx'), type: 'expense', amountCents: 1890, category: 'salud', note: 'Farmacia', date: dayInMonth(9), fixedBillId: '', createdAt: Date.now() - 7000 },
      { id: randomId('tx'), type: 'expense', amountCents: 6240, category: 'supermercado', note: 'Frutería y carnicería', date: dayInMonth(12), fixedBillId: '', createdAt: Date.now() - 6500 },
      { id: randomId('tx'), type: 'expense', amountCents: 320, category: 'cafes', note: 'Pan y café', date: dayInMonth(14), fixedBillId: '', createdAt: Date.now() - 6000 },
      { id: randomId('tx'), type: 'expense', amountCents: 1500, category: 'transporte', note: 'Recarga tarjeta de autobús', date: dayInMonth(15), fixedBillId: '', createdAt: Date.now() - 5500 },
      { id: randomId('tx'), type: 'expense', amountCents: 850, category: 'cafes', note: 'Merienda con amigas', date: dayInMonth(18), fixedBillId: '', createdAt: Date.now() - 5000 },
      { id: randomId('tx'), type: 'expense', amountCents: 5380, category: 'supermercado', note: 'Compra semanal', date: dayInMonth(Math.max(1, maxDay - 1)), fixedBillId: '', createdAt: Date.now() - 4000 },
      { id: randomId('tx'), type: 'expense', amountCents: 640, category: 'otros', note: 'Ferretería (pilas y bombilla)', date: getTodayISO(), fixedBillId: '', createdAt: Date.now() - 2000 },

      /* Mes anterior para que se vea la comparativa */
      { id: randomId('tx'), type: 'income', amountCents: 125000, category: 'pension', note: 'Pensión mensual', date: dayInPrev(1), fixedBillId: '', createdAt: Date.now() - 50000 },
      { id: randomId('tx'), type: 'expense', amountCents: 21500, category: 'casa', note: 'Recibos del mes pasado', date: dayInPrev(5), fixedBillId: '', createdAt: Date.now() - 49000 },
      { id: randomId('tx'), type: 'expense', amountCents: 28500, category: 'supermercado', note: 'Compras del mes pasado', date: dayInPrev(12), fixedBillId: '', createdAt: Date.now() - 48000 },
      { id: randomId('tx'), type: 'expense', amountCents: 6400, category: 'ropa', note: 'Chaqueta de entretiempo', date: dayInPrev(18), fixedBillId: '', createdAt: Date.now() - 47000 }
    ];

    demo.goals = [
      { id: randomId('goal'), name: 'Fondo para imprevistos', emoji: '🛡️', targetCents: 100000, savedCents: 45000 },
      { id: randomId('goal'), name: 'Viaje en verano', emoji: '🏖️', targetCents: 60000, savedCents: 22000 }
    ];

    demo.wishes = [
      { id: randomId('wish'), name: 'Bolso beige del escaparate', amountCents: 3900, createdAt: Date.now() - (52 * 3600 * 1000) },
      { id: randomId('wish'), name: 'Juego de sábanas nuevas', amountCents: 2800, createdAt: Date.now() - (6 * 3600 * 1000) }
    ];
    demo.wishSavedTotalCents = 4200;

    return demo;
  }

  /* ========================================================================
     SNAPSHOT PARA DESHACER + AVISOS TOAST + CONFIRMACIÓN
     ======================================================================== */
  function takeUndoSnapshot() {
    lastUndoSnapshot = JSON.stringify(state);
  }

  function showToast(message, allowUndo) {
    var bar = document.getElementById('toast-bar');
    var text = document.getElementById('toast-text');
    var undoBtn = document.getElementById('toast-undo-btn');

    text.textContent = message;
    undoBtn.hidden = !allowUndo || !lastUndoSnapshot;
    bar.hidden = false;

    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      bar.hidden = true;
    }, allowUndo ? 6500 : 4000);
  }

  function performUndo() {
    if (!lastUndoSnapshot) return;
    try {
      state = sanitizeState(JSON.parse(lastUndoSnapshot));
      lastUndoSnapshot = null;
      saveState();
      renderAll();
      showToast('✓ Último cambio deshecho.', false);
    } catch (e) {
      showToast('No se pudo deshacer el cambio.', false);
    }
  }

  function askConfirm(title, message, okLabel, onConfirm, danger) {
    var modal = document.getElementById('confirm-modal');
    document.getElementById('confirm-title').textContent = title;
    document.getElementById('confirm-message').textContent = message;
    var okBtn = document.getElementById('confirm-ok-btn');
    okBtn.textContent = okLabel || 'Sí, continuar';
    okBtn.className = danger === false ? 'btn btn-primary btn-lg' : 'btn btn-danger btn-lg';
    confirmCallback = onConfirm;
    modal.hidden = false;
    document.getElementById('confirm-cancel-btn').focus();
  }

  function closeModal(id) {
    var el = document.getElementById(id);
    if (el) el.hidden = true;
  }

  /* ========================================================================
     TAMAÑO DE LETRA Y NAVEGACIÓN
     ======================================================================== */
  function applyFontSize(size) {
    var valid = ['normal', 'large', 'xlarge'].indexOf(size) !== -1 ? size : 'normal';
    state.settings.fontSize = valid;
    document.documentElement.setAttribute('data-font-size', valid);
    saveState();

    document.querySelectorAll('[data-set-font]').forEach(function (btn) {
      btn.classList.toggle('is-active', btn.getAttribute('data-set-font') === valid);
    });
  }

  function switchView(viewName) {
    currentView = viewName;
    document.querySelectorAll('.view-section').forEach(function (sec) {
      var active = sec.id === 'view-' + viewName;
      sec.hidden = !active;
      sec.classList.toggle('is-active', active);
    });
    document.querySelectorAll('.nav-tab, .mobile-nav-btn').forEach(function (btn) {
      btn.classList.toggle('is-active', btn.getAttribute('data-view') === viewName);
    });
    window.scrollTo({ top: 0, behavior: 'smooth' });
    renderAll();
  }

  /* ========================================================================
     RENDERIZADO GENERAL
     ======================================================================== */
  function renderHeader() {
    var name = state.settings.userName.trim();
    var greetEl = document.getElementById('header-greeting');
    greetEl.textContent = name
      ? 'Hola, ' + name + ' · Tu cuaderno privado en euros'
      : 'Tu cuaderno privado de gastos y ahorros';

    var lockBtn = document.getElementById('btn-header-lock');
    var privChip = document.getElementById('btn-header-privacy');
    lockBtn.hidden = !state.settings.pinEnabled;
    privChip.hidden = state.settings.pinEnabled;

    document.getElementById('demo-banner').hidden = !state.isDemo;

    document.querySelectorAll('[data-set-font]').forEach(function (btn) {
      btn.classList.toggle('is-active', btn.getAttribute('data-set-font') === state.settings.fontSize);
    });

    /* Títulos de mes sincronizados */
    var mTitle = formatMonthTitle(selectedMonth);
    document.getElementById('inicio-month-title').textContent = mTitle;
    document.getElementById('mov-month-title').textContent = mTitle;
    document.getElementById('print-month-label').textContent = 'Mes: ' + mTitle + (name ? ' · ' + name : '');

    var isCurrentMonth = selectedMonth === getCurrentMonthKey();
    document.querySelectorAll('.btn-back-today').forEach(function (b) {
      b.hidden = isCurrentMonth;
    });
  }

  function renderInicio() {
    var stats = getMonthStats(selectedMonth);
    var limitCents = getEffectiveMonthlyLimitCents();
    var todayMonth = getCurrentMonthKey();

    /* 1. Banner de gastos fijos pendientes */
    var pendingFixed = getPendingFixedBills(selectedMonth);
    var fixedBanner = document.getElementById('fixed-bills-banner');
    if (pendingFixed.length > 0) {
      var pendingSum = pendingFixed.reduce(function (acc, f) { return acc + f.amountCents; }, 0);
      document.getElementById('fixed-bills-banner-title').textContent =
        'Tienes ' + pendingFixed.length + (pendingFixed.length === 1 ? ' gasto fijo pendiente' : ' gastos fijos pendientes') + ' en ' + formatMonthTitle(selectedMonth);
      document.getElementById('fixed-bills-banner-desc').textContent =
        pendingFixed.map(function (f) { return f.name; }).join(', ') + ' (en total ' + formatEuros(pendingSum) + ').';
      fixedBanner.hidden = false;
    } else {
      fixedBanner.hidden = true;
    }

    /* 2. Semáforo del mes y guía diaria */
    var badge = document.getElementById('status-badge');
    var headline = document.getElementById('budget-headline');
    var barWrap = document.getElementById('monthly-progress-wrap');
    var bar = document.getElementById('monthly-progress-bar');
    var caption = document.getElementById('monthly-progress-caption');
    var dailyBox = document.getElementById('daily-guide-box');

    if (limitCents > 0) {
      var pct = Math.round((stats.expenseCents / limitCents) * 100);
      var clampedPct = Math.min(100, Math.max(0, pct));
      var remainingCents = limitCents - stats.expenseCents;

      barWrap.hidden = false;
      barWrap.setAttribute('aria-valuenow', String(clampedPct));
      bar.style.width = clampedPct + '%';

      if (remainingCents < 0) {
        badge.className = 'status-badge status-over';
        badge.textContent = '⚠️ Te has pasado del tope';
        bar.className = 'progress-fill is-over';
        headline.innerHTML =
          'Has gastado <span class="budget-big-num">' + formatEuros(stats.expenseCents) + '</span>' +
          ' de tu tope de <strong>' + formatEuros(limitCents) + '</strong>.';
        caption.innerHTML =
          '<span>Has usado el <strong>' + pct + ' %</strong> de tu presupuesto</span>' +
          '<span>Te has pasado en <strong>' + formatEuros(Math.abs(remainingCents)) + '</strong></span>';
      } else if (pct >= 80) {
        badge.className = 'status-badge status-warn';
        badge.textContent = '🟡 ¡Cuidado, cerca del tope!';
        bar.className = 'progress-fill is-warn';
        headline.innerHTML =
          'Has gastado <span class="budget-big-num">' + formatEuros(stats.expenseCents) + '</span>' +
          ' de <strong>' + formatEuros(limitCents) + '</strong>.';
        caption.innerHTML =
          '<span>Llevas el <strong>' + pct + ' %</strong> de tu tope</span>' +
          '<span>Te quedan <strong>' + formatEuros(remainingCents) + '</strong></span>';
      } else {
        badge.className = 'status-badge status-good';
        badge.textContent = '🟢 Vas muy bien';
        bar.className = 'progress-fill';
        headline.innerHTML =
          'Te quedan <span class="budget-big-num">' + formatEuros(remainingCents) + '</span>' +
          ' por gastar este mes.';
        caption.innerHTML =
          '<span>Llevas gastado <strong>' + formatEuros(stats.expenseCents) + '</strong> (' + pct + ' %)</span>' +
          '<span>Tope mensual: <strong>' + formatEuros(limitCents) + '</strong></span>';
      }

      /* Guía diaria clara */
      if (selectedMonth === todayMonth) {
        var today = new Date();
        var daysInMonth = getDaysInMonth(selectedMonth);
        var daysLeft = Math.max(1, daysInMonth - today.getDate() + 1);
        if (remainingCents > 0) {
          var perDay = Math.floor(remainingCents / daysLeft);
          dailyBox.className = pct >= 80 ? 'daily-guide-box is-warn' : 'daily-guide-box';
          dailyBox.innerHTML =
            '📅 <strong>Guía para hoy:</strong> puedes gastar hasta <strong>' + formatEuros(perDay) + ' al día</strong> ' +
            'durante los ' + (daysLeft === 1 ? 'último día' : daysLeft + ' días que quedan') + ' de mes para cumplir tu ahorro.';
        } else if (remainingCents === 0) {
          dailyBox.className = 'daily-guide-box is-warn';
          dailyBox.innerHTML =
            '📅 <strong>Has llegado justo a tu tope del mes.</strong> Intenta no hacer más gastos hasta que empiece el mes que viene.';
        } else {
          dailyBox.className = 'daily-guide-box is-over';
          dailyBox.innerHTML =
            '⚠️ <strong>Has superado tu tope en ' + formatEuros(Math.abs(remainingCents)) + '.</strong> ' +
            'Intenta dejar solo los gastos imprescindibles hasta final de mes.';
        }
      } else if (selectedMonth < todayMonth) {
        dailyBox.className = remainingCents >= 0 ? 'daily-guide-box' : 'daily-guide-box is-over';
        dailyBox.innerHTML = remainingCents >= 0
          ? '✅ <strong>Mes cerrado:</strong> te sobraron <strong>' + formatEuros(remainingCents) + '</strong> respecto a tu tope mensual.'
          : '📌 <strong>Mes cerrado:</strong> gastaste <strong>' + formatEuros(Math.abs(remainingCents)) + '</strong> por encima de tu tope mensual.';
      } else {
        dailyBox.className = 'daily-guide-box';
        dailyBox.innerHTML = '🗓️ <strong>Mes futuro:</strong> tienes previsto un tope de <strong>' + formatEuros(limitCents) + '</strong>.';
      }
    } else {
      badge.className = 'status-badge status-good';
      badge.textContent = 'Sin tope fijado';
      barWrap.hidden = true;
      headline.innerHTML =
        'Llevas gastado <span class="budget-big-num">' + formatEuros(stats.expenseCents) + '</span> en ' + escapeHtml(formatMonthTitle(selectedMonth)) + '.';
      caption.innerHTML = '';
      dailyBox.className = 'daily-guide-box';
      dailyBox.innerHTML =
        '💡 Si pones un <strong>tope mensual</strong> en <button type="button" class="link-btn" data-jump-view="ahorro">Ahorro y Topes</button>, ' +
        'te diremos cada día cuánto puedes gastar sin pasarte.';
    }

    /* Comparativa con el mes anterior */
    var prevKey = shiftMonthKey(selectedMonth, -1);
    var prevStats = getMonthStats(prevKey);
    var compBox = document.getElementById('month-comparison-note');
    if (prevStats.expenseCents > 0 && stats.expenseCents > 0) {
      var diff = prevStats.expenseCents - stats.expenseCents;
      if (diff > 0) {
        compBox.innerHTML = '📉 En ' + escapeHtml(formatMonthTitle(prevKey)) + ' gastaste <strong>' + formatEuros(prevStats.expenseCents) + '</strong>. ¡Este mes llevas <strong>' + formatEuros(diff) + ' menos</strong>!';
      } else if (diff < 0) {
        compBox.innerHTML = '📈 En ' + escapeHtml(formatMonthTitle(prevKey)) + ' gastaste <strong>' + formatEuros(prevStats.expenseCents) + '</strong>. Este mes llevas <strong>' + formatEuros(Math.abs(diff)) + ' más</strong>.';
      } else {
        compBox.innerHTML = '⚖️ Llevas exactamente el mismo gasto que en ' + escapeHtml(formatMonthTitle(prevKey)) + '.';
      }
      compBox.hidden = false;
    } else {
      compBox.hidden = true;
    }

    /* 3 KPIs */
    document.getElementById('kpi-income').textContent = formatEuros(stats.incomeCents);
    document.getElementById('kpi-expense').textContent = formatEuros(stats.expenseCents);
    var balEl = document.getElementById('kpi-balance');
    balEl.textContent = formatEuros(stats.balanceCents, { signed: true });
    var balTile = balEl.closest('.kpi-balance');
    balTile.classList.toggle('is-positive', stats.balanceCents > 0);
    balTile.classList.toggle('is-negative', stats.balanceCents < 0);

    /* 3. Avisos útiles para ahorrar */
    var insights = [];
    if (stats.smallCount >= 3) {
      insights.push(
        '☕ <strong>Ojo a los gastos pequeños:</strong> este mes llevas <strong>' + stats.smallCount +
        ' gastos de 12 € o menos</strong> que juntos suman <strong>' + formatEuros(stats.smallTotalCents) + '</strong>.'
      );
    }

    EXPENSE_CATEGORIES.forEach(function (cat) {
      var cap = state.categoryLimits[cat.id] || 0;
      var spent = stats.byCategory[cat.id] || 0;
      if (cap > 0 && spent > 0) {
        var cPct = Math.round((spent / cap) * 100);
        if (spent > cap) {
          insights.push(
            '🔴 En <strong>' + cat.emoji + ' ' + escapeHtml(cat.name) + '</strong> te has pasado de tu tope (' +
            formatEuros(spent) + ' de ' + formatEuros(cap) + ').'
          );
        } else if (cPct >= 80) {
          insights.push(
            '🟡 En <strong>' + cat.emoji + ' ' + escapeHtml(cat.name) + '</strong> llevas ya el <strong>' + cPct +
            ' %</strong> de tu tope (' + formatEuros(spent) + ' de ' + formatEuros(cap) + ').'
          );
        }
      }
    });

    if (state.settings.monthlySavingsGoalCents > 0 && stats.incomeCents > 0 && stats.balanceCents >= state.settings.monthlySavingsGoalCents) {
      insights.push(
        '🌟 <strong>¡Objetivo de ahorro cumplido!</strong> Ahora mismo ahorras <strong>' + formatEuros(stats.balanceCents) +
        '</strong> (tu meta es ' + formatEuros(state.settings.monthlySavingsGoalCents) + ').'
      );
    }

    if (state.wishSavedTotalCents > 0) {
      insights.push(
        '🎉 Gracias a la lista <strong>«Lo pienso 2 días»</strong> ya has evitado gastar <strong>' +
        formatEuros(state.wishSavedTotalCents) + '</strong> en compras impulsivas.'
      );
    }

    var insightsCard = document.getElementById('insights-card');
    var insightsList = document.getElementById('insights-list');
    if (insights.length > 0) {
      insightsList.innerHTML = insights.map(function (html) { return '<li>' + html + '</li>'; }).join('');
      insightsCard.hidden = false;
    } else {
      insightsCard.hidden = true;
    }

    /* 4. Desglose visual por categoría */
    var breakdownEl = document.getElementById('category-breakdown-list');
    var rows = EXPENSE_CATEGORIES
      .map(function (c) {
        return {
          cat: c,
          spent: stats.byCategory[c.id] || 0,
          cap: state.categoryLimits[c.id] || 0
        };
      })
      .filter(function (r) { return r.spent > 0; })
      .sort(function (a, b) { return b.spent - a.spent; });

    if (rows.length === 0) {
      breakdownEl.innerHTML =
        '<div class="empty-state">' +
        '<span class="empty-state-emoji">🌱</span>' +
        '<strong>Todavía no hay gastos apuntados en ' + escapeHtml(formatMonthTitle(selectedMonth)) + '.</strong>' +
        '<p>Cuando apuntes tus compras, aquí verás de un vistazo en qué se va el dinero.</p>' +
        '</div>';
    } else {
      breakdownEl.innerHTML = rows.map(function (r) {
        var share = stats.expenseCents > 0 ? Math.round((r.spent / stats.expenseCents) * 100) : 0;
        var capHtml = '';
        var barClass = 'progress-fill';
        var barWidth = share;

        if (r.cap > 0) {
          var capPct = Math.round((r.spent / r.cap) * 100);
          barWidth = Math.min(100, capPct);
          if (r.spent > r.cap) {
            capHtml = '<span class="breakdown-cap over">Tope: ' + formatEuros(r.cap) + ' (pasado)</span>';
            barClass = 'progress-fill is-over';
          } else if (capPct >= 80) {
            capHtml = '<span class="breakdown-cap warn">Tope: ' + formatEuros(r.cap) + ' (' + capPct + ' %)</span>';
            barClass = 'progress-fill is-warn';
          } else {
            capHtml = '<span class="breakdown-cap good">Tope: ' + formatEuros(r.cap) + '</span>';
          }
        }

        return (
          '<button type="button" class="breakdown-row" data-jump-category="' + r.cat.id + '">' +
            '<div class="breakdown-top">' +
              '<span class="breakdown-name"><span>' + r.cat.emoji + '</span> ' + escapeHtml(r.cat.name) + '</span>' +
              '<span class="breakdown-meta">' +
                capHtml +
                '<span>' + formatEuros(r.spent) + '</span>' +
                '<span class="breakdown-pct">(' + share + ' %)</span>' +
              '</span>' +
            '</div>' +
            '<div class="progress-track progress-sm">' +
              '<div class="' + barClass + '" style="width:' + barWidth + '%"></div>' +
            '</div>' +
          '</button>'
        );
      }).join('');
    }

    /* 5. Últimos 5 movimientos */
    var recentEl = document.getElementById('recent-tx-list');
    var recent = stats.list.slice(0, 5);
    if (recent.length === 0) {
      recentEl.innerHTML =
        '<div class="empty-state">' +
        '<span class="empty-state-emoji">📒</span>' +
        '<strong>Aún no has apuntado nada este mes.</strong>' +
        '<p>Pulsa arriba en <strong>«Apuntar un gasto»</strong> o <strong>«Apuntar un ingreso»</strong> para empezar.</p>' +
        '</div>';
    } else {
      recentEl.innerHTML = recent.map(function (t) { return renderTransactionRow(t, true); }).join('');
    }
  }

  function renderTransactionRow(t, showDate) {
    var meta = getCategoryMeta(t.category, t.type);
    var title = t.note ? t.note : meta.name;
    var subParts = [meta.name];
    if (showDate) subParts.push(formatShortDate(t.date));
    var sign = t.type === 'income' ? '+' : '−';

    return (
      '<div class="tx-item">' +
        '<div class="tx-left">' +
          '<span class="tx-emoji" aria-hidden="true">' + meta.emoji + '</span>' +
          '<div>' +
            '<div class="tx-title">' + escapeHtml(title) + '</div>' +
            '<div class="tx-sub">' + escapeHtml(subParts.join(' · ')) + '</div>' +
          '</div>' +
        '</div>' +
        '<div class="tx-right">' +
          '<span class="tx-amount ' + t.type + '">' + sign + formatEuros(t.amountCents) + '</span>' +
          '<div class="tx-actions no-print">' +
            '<button type="button" class="btn btn-outline btn-sm" data-edit-tx="' + escapeHtml(t.id) + '">Editar</button>' +
            '<button type="button" class="btn btn-danger-outline btn-sm" data-delete-tx="' + escapeHtml(t.id) + '">Borrar</button>' +
          '</div>' +
        '</div>' +
      '</div>'
    );
  }

  function renderMovimientos() {
    var stats = getMonthStats(selectedMonth);

    /* Resumen superior */
    document.getElementById('mov-summary-strip').innerHTML =
      '<div class="strip-pill"><span>Ingresos</span><strong style="color:var(--primary-hover)">' + formatEuros(stats.incomeCents) + '</strong></div>' +
      '<div class="strip-pill"><span>Gastos</span><strong style="color:var(--expense)">' + formatEuros(stats.expenseCents) + '</strong></div>' +
      '<div class="strip-pill"><span>Saldo del mes</span><strong>' + formatEuros(stats.balanceCents, { signed: true }) + '</strong></div>';

    /* Poblar select de categorías */
    var catSelect = document.getElementById('filter-category');
    var desiredOpts = filterType === 'income'
      ? INCOME_CATEGORIES
      : (filterType === 'expense' ? EXPENSE_CATEGORIES : ALL_CATEGORIES);

    var optionsHtml = '<option value="all">Todas las categorías</option>' +
      desiredOpts.map(function (c) {
        return '<option value="' + c.id + '">' + c.emoji + ' ' + escapeHtml(c.name) + '</option>';
      }).join('');
    catSelect.innerHTML = optionsHtml;
    if (desiredOpts.some(function (c) { return c.id === filterCategory; })) {
      catSelect.value = filterCategory;
    } else {
      filterCategory = 'all';
      catSelect.value = 'all';
    }

    document.querySelectorAll('[data-filter-type]').forEach(function (btn) {
      btn.classList.toggle('is-active', btn.getAttribute('data-filter-type') === filterType);
    });

    var hasActiveFilters = filterType !== 'all' || filterCategory !== 'all' || filterSearch.trim() !== '';
    document.getElementById('btn-reset-filters').hidden = !hasActiveFilters;

    /* Filtrar movimientos */
    var needle = filterSearch.trim().toLowerCase();
    var filtered = stats.list.filter(function (t) {
      if (filterType !== 'all' && t.type !== filterType) return false;
      if (filterCategory !== 'all' && t.category !== filterCategory) return false;
      if (needle) {
        var meta = getCategoryMeta(t.category, t.type);
        var hay = (t.note + ' ' + meta.name).toLowerCase();
        if (hay.indexOf(needle) === -1) return false;
      }
      return true;
    });

    var container = document.getElementById('all-tx-list');
    if (filtered.length === 0) {
      container.innerHTML =
        '<div class="card empty-state">' +
        '<span class="empty-state-emoji">🔍</span>' +
        '<strong>No hay movimientos que mostrar con estos filtros.</strong>' +
        '<p>' + (hasActiveFilters ? 'Prueba a pulsar «Quitar filtros».' : 'Pulsa arriba en «Apuntar gasto» para registrar tu primera compra.') + '</p>' +
        '</div>';
      return;
    }

    /* Agrupar por día */
    var groups = [];
    var byDate = {};
    filtered.forEach(function (t) {
      if (!byDate[t.date]) {
        byDate[t.date] = { date: t.date, items: [], dayExpense: 0 };
        groups.push(byDate[t.date]);
      }
      byDate[t.date].items.push(t);
      if (t.type === 'expense') byDate[t.date].dayExpense += t.amountCents;
    });

    container.innerHTML = groups.map(function (g) {
      var daySumHtml = g.dayExpense > 0
        ? '<span>Gastado ese día: ' + formatEuros(g.dayExpense) + '</span>'
        : '';
      return (
        '<div class="day-group">' +
          '<div class="day-group-header">' +
            '<span>' + escapeHtml(formatDayGroupTitle(g.date)) + '</span>' +
            daySumHtml +
          '</div>' +
          g.items.map(function (t) { return renderTransactionRow(t, false); }).join('') +
        '</div>'
      );
    }).join('');
  }

  function renderAhorro() {
    var stats = getMonthStats(selectedMonth);

    /* 1. Plan mensual */
    document.getElementById('plan-income').value = centsToInput(state.settings.monthlyIncomeCents);
    document.getElementById('plan-savings').value = centsToInput(state.settings.monthlySavingsGoalCents);
    document.getElementById('plan-limit').value = centsToInput(state.settings.monthlyLimitCents);

    /* 2. Topes por categoría */
    var limitsContainer = document.getElementById('category-limits-list');
    limitsContainer.innerHTML = EXPENSE_CATEGORIES.map(function (cat) {
      var cap = state.categoryLimits[cat.id] || 0;
      var spent = stats.byCategory[cat.id] || 0;
      var barHtml = '';
      if (cap > 0) {
        var pct = Math.min(100, Math.round((spent / cap) * 100));
        var cls = spent > cap ? 'progress-fill is-over' : (pct >= 80 ? 'progress-fill is-warn' : 'progress-fill');
        barHtml = '<div class="progress-track progress-sm"><div class="' + cls + '" style="width:' + pct + '%"></div></div>';
      }
      return (
        '<div class="limit-item">' +
          '<div class="limit-top">' +
            '<label class="limit-label" for="cat-limit-' + cat.id + '">' + cat.emoji + ' ' + escapeHtml(cat.name) + '</label>' +
            '<span class="limit-spent">Este mes: ' + formatEuros(spent) + '</span>' +
          '</div>' +
          '<div class="euro-input-wrap">' +
            '<input type="text" inputmode="decimal" id="cat-limit-' + cat.id + '" data-cat-limit-input="' + cat.id + '" value="' + escapeHtml(centsToInput(cap)) + '" placeholder="Sin tope">' +
            '<span class="euro-suffix">€</span>' +
          '</div>' +
          barHtml +
        '</div>'
      );
    }).join('');

    /* 3. Gastos fijos */
    var fixedSelect = document.getElementById('fixed-category');
    if (fixedSelect.options.length === 0) {
      fixedSelect.innerHTML = EXPENSE_CATEGORIES.map(function (c) {
        return '<option value="' + c.id + '">' + c.emoji + ' ' + escapeHtml(c.name) + '</option>';
      }).join('');
      fixedSelect.value = 'casa';
    }

    var pendingFixed = getPendingFixedBills(selectedMonth);
    var pendingIds = {};
    pendingFixed.forEach(function (f) { pendingIds[f.id] = true; });

    var applyPageBtn = document.getElementById('btn-apply-fixed-page');
    applyPageBtn.hidden = pendingFixed.length === 0;
    if (pendingFixed.length > 0) {
      applyPageBtn.textContent = '✓ Apuntar ' + pendingFixed.length + ' pendiente' + (pendingFixed.length === 1 ? '' : 's') + ' en ' + formatMonthTitle(selectedMonth);
    }

    var fixedListEl = document.getElementById('fixed-bills-list');
    if (state.fixedBills.length === 0) {
      fixedListEl.innerHTML =
        '<div class="empty-state">' +
        '<strong>Todavía no has guardado gastos fijos.</strong>' +
        '<p>Añade aquí tus recibos de siempre (luz, agua, teléfono, alquiler...) para apuntarlos cada mes con un clic.</p>' +
        '</div>';
    } else {
      var totalFixed = state.fixedBills.reduce(function (a, b) { return a + b.amountCents; }, 0);
      fixedListEl.innerHTML = state.fixedBills.map(function (fb) {
        var meta = getCategoryMeta(fb.category, 'expense');
        var isApplied = !pendingIds[fb.id];
        return (
          '<div class="fixed-row">' +
            '<div class="tx-left">' +
              '<span class="tx-emoji" aria-hidden="true">' + meta.emoji + '</span>' +
              '<div>' +
                '<div class="tx-title">' + escapeHtml(fb.name) + '</div>' +
                '<div class="tx-sub">' + escapeHtml(meta.name) + (isApplied ? ' · <span class="fixed-status">✓ Ya apuntado este mes</span>' : '') + '</div>' +
              '</div>' +
            '</div>' +
            '<div class="tx-right">' +
              '<strong>' + formatEuros(fb.amountCents) + '</strong>' +
              '<button type="button" class="btn btn-danger-outline btn-sm" data-delete-fixed="' + escapeHtml(fb.id) + '">Quitar</button>' +
            '</div>' +
          '</div>'
        );
      }).join('') +
      '<p class="muted" style="margin-top:0.5rem;">Total de tus gastos fijos cada mes: <strong>' + formatEuros(totalFixed) + '</strong></p>';
    }

    /* 4. Mis huchas */
    var goalsEl = document.getElementById('goals-list');
    if (state.goals.length === 0) {
      goalsEl.innerHTML =
        '<div class="empty-state" style="grid-column:1 / -1;">' +
        '<span class="empty-state-emoji">🐷</span>' +
        '<strong>Aún no tienes ninguna hucha creada.</strong>' +
        '<p>Crea una para imprevistos, vacaciones o cualquier ilusión que tengas.</p>' +
        '</div>';
    } else {
      goalsEl.innerHTML = state.goals.map(function (g) {
        var pct = g.targetCents > 0 ? Math.min(100, Math.round((g.savedCents / g.targetCents) * 100)) : 0;
        var done = g.savedCents >= g.targetCents;
        return (
          '<div class="goal-card">' +
            '<div class="goal-head">' +
              '<div class="goal-title"><span>' + escapeHtml(g.emoji) + '</span> ' + escapeHtml(g.name) + '</div>' +
              '<strong>' + pct + ' %</strong>' +
            '</div>' +
            '<div class="goal-nums">' +
              'Guardado: <strong>' + formatEuros(g.savedCents) + '</strong> de ' + formatEuros(g.targetCents) +
              (done ? ' · 🎉 ¡Conseguido!' : ' (te faltan ' + formatEuros(g.targetCents - g.savedCents) + ')') +
            '</div>' +
            '<div class="progress-track progress-sm"><div class="progress-fill" style="width:' + pct + '%"></div></div>' +
            '<div class="goal-actions">' +
              '<button type="button" class="btn btn-primary btn-sm" data-goal-move="add" data-goal-id="' + escapeHtml(g.id) + '">+ Meter dinero</button>' +
              '<button type="button" class="btn btn-outline btn-sm" data-goal-move="sub" data-goal-id="' + escapeHtml(g.id) + '">− Sacar</button>' +
              '<button type="button" class="btn btn-outline btn-sm" data-edit-goal="' + escapeHtml(g.id) + '">Editar</button>' +
              '<button type="button" class="btn btn-danger-outline btn-sm" data-delete-goal="' + escapeHtml(g.id) + '">Borrar</button>' +
            '</div>' +
          '</div>'
        );
      }).join('');
    }

    /* 5. Lista Lo pienso 2 días */
    var savedBadge = document.getElementById('wish-saved-badge');
    if (state.wishSavedTotalCents > 0) {
      document.getElementById('wish-saved-total').textContent = formatEuros(state.wishSavedTotalCents);
      savedBadge.hidden = false;
    } else {
      savedBadge.hidden = true;
    }

    var wishListEl = document.getElementById('wish-list');
    if (state.wishes.length === 0) {
      wishListEl.innerHTML =
        '<div class="empty-state">' +
        '<strong>No tienes compras en pausa ahora mismo.</strong>' +
        '<p>La próxima vez que veas un capricho, apúntalo aquí antes de comprarlo.</p>' +
        '</div>';
    } else {
      var now = Date.now();
      wishListEl.innerHTML = state.wishes.map(function (w) {
        var hoursPassed = (now - (w.createdAt || now)) / (1000 * 3600);
        var ready = hoursPassed >= 48;
        var hoursLeft = Math.max(1, Math.ceil(48 - hoursPassed));
        var statusText = ready
          ? '✅ Ya han pasado 2 días. ¿Lo sigues necesitando?'
          : '⏳ Espera unas ' + hoursLeft + (hoursLeft === 1 ? ' hora más' : ' horas más') + ' antes de decidir.';

        return (
          '<div class="wish-item ' + (ready ? 'wish-ready' : '') + '">' +
            '<div>' +
              '<div class="tx-title">' + escapeHtml(w.name) + ' — <strong>' + formatEuros(w.amountCents) + '</strong></div>' +
              '<div class="tx-sub">' + statusText + '</div>' +
            '</div>' +
            '<div class="wish-actions">' +
              '<button type="button" class="btn btn-primary btn-sm" data-wish-skip="' + escapeHtml(w.id) + '">🎉 No lo compro (¡Ahorro!)</button>' +
              '<button type="button" class="btn btn-outline btn-sm" data-wish-buy="' + escapeHtml(w.id) + '">🛍️ Sí, lo compro</button>' +
            '</div>' +
          '</div>'
        );
      }).join('');
    }
  }

  function renderAjustes() {
    document.getElementById('settings-name').value = state.settings.userName;

    var pinBox = document.getElementById('pin-status-box');
    if (state.settings.pinEnabled) {
      pinBox.innerHTML =
        '<div>' +
          '<strong style="color:var(--primary-hover);">🔒 Clave de 4 números ACTIVADA</strong>' +
          '<p class="muted" style="margin:0.2rem 0 0;">Al abrir esta página siempre pedirá tu clave secreta.</p>' +
        '</div>' +
        '<div class="pin-status-actions">' +
          '<button type="button" class="btn btn-primary" id="btn-settings-lock-now">🔒 Bloquear ahora</button>' +
          '<button type="button" class="btn btn-outline" id="btn-settings-change-pin">Cambiar clave</button>' +
          '<button type="button" class="btn btn-danger-outline" id="btn-settings-remove-pin">Quitar clave</button>' +
        '</div>';
    } else {
      pinBox.innerHTML =
        '<div>' +
          '<strong>🔓 Clave de 4 números desactivada</strong>' +
          '<p class="muted" style="margin:0.2rem 0 0;">Si alguien más coge tu móvil, activa una clave de 4 números para que solo tú puedas entrar.</p>' +
        '</div>' +
        '<div class="pin-status-actions">' +
          '<button type="button" class="btn btn-primary btn-lg" id="btn-settings-enable-pin">🔒 Activar clave de 4 números</button>' +
        '</div>';
    }

    renderInstallStatus();
  }

  function renderAll() {
    renderHeader();
    if (currentView === 'inicio') renderInicio();
    else if (currentView === 'movimientos') renderMovimientos();
    else if (currentView === 'ahorro') renderAhorro();
    else if (currentView === 'ajustes') renderAjustes();
  }

  /* ========================================================================
     MODAL: APUNTAR / EDITAR GASTO O INGRESO
     ======================================================================== */
  var selectedTxCategory = '';

  function openTxModal(type, existingTx) {
    var isEdit = Boolean(existingTx);
    var txType = existingTx ? existingTx.type : (type === 'income' ? 'income' : 'expense');

    document.getElementById('tx-id').value = isEdit ? existingTx.id : '';
    document.getElementById('tx-type').value = txType;

    document.getElementById('tx-modal-title').textContent = isEdit
      ? (txType === 'income' ? 'Editar ingreso' : 'Editar gasto')
      : (txType === 'income' ? 'Apuntar un ingreso' : 'Apuntar un gasto');

    document.getElementById('tx-amount-label').textContent = txType === 'income'
      ? '1. ¿Cuánto dinero ha entrado? (€)'
      : '1. ¿Cuánto has gastado? (€)';

    document.getElementById('tx-cat-label').textContent = txType === 'income'
      ? '2. ¿De dónde viene este dinero?'
      : '2. ¿En qué lo has gastado?';

    var submitBtn = document.getElementById('tx-submit-btn');
    submitBtn.textContent = isEdit
      ? '✓ Guardar cambios'
      : (txType === 'income' ? '✓ Guardar ingreso' : '✓ Guardar gasto');
    submitBtn.className = txType === 'income' ? 'btn btn-primary btn-xl' : 'btn btn-expense btn-xl';

    document.getElementById('tx-quick-amounts').hidden = txType === 'income';
    document.getElementById('tx-fixed-option').hidden = isEdit || txType === 'income';
    document.getElementById('tx-also-fixed').checked = false;

    document.getElementById('tx-amount').value = isEdit ? centsToInput(existingTx.amountCents) : '';
    document.getElementById('tx-note').value = isEdit ? existingTx.note : '';
    document.getElementById('tx-amount-error').hidden = true;
    document.getElementById('tx-cat-error').hidden = true;

    /* Renderizar botones de categoría */
    var cats = txType === 'income' ? INCOME_CATEGORIES : EXPENSE_CATEGORIES;
    selectedTxCategory = isEdit ? existingTx.category : cats[0].id;
    renderTxCategoryPicker(cats);

    /* Fecha por defecto */
    var defaultDate = isEdit ? existingTx.date : getDefaultDateForSelectedMonth();
    setTxDateUI(defaultDate);

    document.getElementById('tx-modal').hidden = false;
    setTimeout(function () {
      document.getElementById('tx-amount').focus();
    }, 30);
  }

  function getDefaultDateForSelectedMonth() {
    if (selectedMonth === getCurrentMonthKey()) return getTodayISO();
    return selectedMonth + '-01';
  }

  function renderTxCategoryPicker(cats) {
    var grid = document.getElementById('tx-category-grid');
    grid.innerHTML = cats.map(function (c) {
      var sel = c.id === selectedTxCategory;
      return (
        '<button type="button" class="cat-choice ' + (sel ? 'is-selected' : '') + '" role="radio" aria-checked="' + sel + '" data-pick-cat="' + c.id + '">' +
          '<span class="cat-choice-emoji" aria-hidden="true">' + c.emoji + '</span>' +
          '<span>' + escapeHtml(c.name) + '</span>' +
        '</button>'
      );
    }).join('');
  }

  function setTxDateUI(iso) {
    var today = getTodayISO();
    var yesterday = getYesterdayISO();
    var preset = iso === today ? 'today' : (iso === yesterday ? 'yesterday' : 'other');

    document.getElementById('tx-date').value = iso;
    document.getElementById('tx-date-custom-wrap').hidden = preset !== 'other';
    document.querySelectorAll('[data-date-preset]').forEach(function (btn) {
      btn.classList.toggle('is-active', btn.getAttribute('data-date-preset') === preset);
    });
  }

  function handleTxSubmit(e) {
    e.preventDefault();
    var amountRaw = document.getElementById('tx-amount').value;
    var amountCents = parseEuroToCents(amountRaw);
    var amountErr = document.getElementById('tx-amount-error');
    var catErr = document.getElementById('tx-cat-error');

    amountErr.hidden = true;
    catErr.hidden = true;

    if (!amountCents || amountCents <= 0) {
      amountErr.textContent = 'Escribe una cantidad en euros mayor que 0 (por ejemplo: 12,50).';
      amountErr.hidden = false;
      document.getElementById('tx-amount').focus();
      return;
    }

    if (!selectedTxCategory) {
      catErr.textContent = 'Elige una categoría tocando uno de los recuadros.';
      catErr.hidden = false;
      return;
    }

    var txId = document.getElementById('tx-id').value;
    var txType = document.getElementById('tx-type').value;
    var note = document.getElementById('tx-note').value.trim().slice(0, 80);
    var date = document.getElementById('tx-date').value;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) date = getTodayISO();

    var alsoFixed = !txId && txType === 'expense' && document.getElementById('tx-also-fixed').checked;

    takeUndoSnapshot();

    var fixedId = '';
    if (alsoFixed) {
      var meta = getCategoryMeta(selectedTxCategory, 'expense');
      fixedId = randomId('fix');
      state.fixedBills.push({
        id: fixedId,
        name: note || meta.name,
        amountCents: amountCents,
        category: selectedTxCategory
      });
    }

    if (txId) {
      for (var i = 0; i < state.transactions.length; i++) {
        if (state.transactions[i].id === txId) {
          state.transactions[i].amountCents = amountCents;
          state.transactions[i].category = selectedTxCategory;
          state.transactions[i].note = note;
          state.transactions[i].date = date;
          break;
        }
      }
    } else {
      state.transactions.push({
        id: randomId('tx'),
        type: txType,
        amountCents: amountCents,
        category: selectedTxCategory,
        note: note,
        date: date,
        fixedBillId: fixedId,
        createdAt: Date.now()
      });
    }

    /* Cambiar al mes de la fecha guardada para que la usuaria siempre vea su apunte */
    selectedMonth = date.slice(0, 7);
    saveState();
    closeModal('tx-modal');
    renderAll();

    var catMeta = getCategoryMeta(selectedTxCategory, txType);
    var msg = txId
      ? '✓ Cambios guardados (' + formatEuros(amountCents) + ').'
      : (txType === 'income'
        ? '✓ Ingreso apuntado: ' + formatEuros(amountCents) + ' en ' + catMeta.name + '.'
        : '✓ Gasto apuntado: ' + formatEuros(amountCents) + ' en ' + catMeta.name + '.');
    showToast(msg, true);
  }

  /* ========================================================================
     GASTOS FIJOS, HUCHAS Y LISTA LO PIENSO 2 DÍAS
     ======================================================================== */
  function applyPendingFixedBills() {
    var pending = getPendingFixedBills(selectedMonth);
    if (pending.length === 0) return;

    takeUndoSnapshot();
    var targetDate = selectedMonth === getCurrentMonthKey() ? getTodayISO() : selectedMonth + '-01';
    pending.forEach(function (fb, idx) {
      state.transactions.push({
        id: randomId('tx'),
        type: 'expense',
        amountCents: fb.amountCents,
        category: fb.category,
        note: fb.name,
        date: targetDate,
        fixedBillId: fb.id,
        createdAt: Date.now() + idx
      });
    });

    saveState();
    renderAll();
    showToast('✓ Apuntados ' + pending.length + ' gastos fijos en ' + formatMonthTitle(selectedMonth) + '.', true);
  }

  var selectedGoalEmoji = '🐷';

  function openGoalModal(existingGoal) {
    var isEdit = Boolean(existingGoal);
    document.getElementById('goal-modal-title').textContent = isEdit ? 'Editar hucha' : 'Crear una hucha nueva';
    document.getElementById('goal-id').value = isEdit ? existingGoal.id : '';
    document.getElementById('goal-name').value = isEdit ? existingGoal.name : '';
    document.getElementById('goal-target').value = isEdit ? centsToInput(existingGoal.targetCents) : '';
    document.getElementById('goal-saved').value = isEdit ? centsToInput(existingGoal.savedCents) : '';
    document.getElementById('goal-error').hidden = true;

    selectedGoalEmoji = isEdit ? existingGoal.emoji : '🐷';
    document.querySelectorAll('[data-goal-emoji]').forEach(function (b) {
      b.classList.toggle('is-active', b.getAttribute('data-goal-emoji') === selectedGoalEmoji);
    });

    document.getElementById('goal-modal').hidden = false;
    setTimeout(function () { document.getElementById('goal-name').focus(); }, 30);
  }

  function openGoalMoveModal(goalId, dir) {
    var goal = state.goals.find(function (g) { return g.id === goalId; });
    if (!goal) return;

    document.getElementById('goal-move-id').value = goal.id;
    document.getElementById('goal-move-dir').value = dir;
    document.getElementById('goal-move-title').textContent = dir === 'add'
      ? 'Meter dinero en «' + goal.name + '»'
      : 'Sacar dinero de «' + goal.name + '»';
    document.getElementById('goal-move-desc').textContent =
      'Ahora mismo tienes ' + formatEuros(goal.savedCents) + ' guardados (meta: ' + formatEuros(goal.targetCents) + ').';
    document.getElementById('goal-move-amount').value = '';
    document.getElementById('goal-move-error').hidden = true;

    var subBtn = document.getElementById('goal-move-submit');
    subBtn.textContent = dir === 'add' ? '✓ Meter en la hucha' : '✓ Sacar de la hucha';
    subBtn.className = dir === 'add' ? 'btn btn-primary btn-lg' : 'btn btn-outline btn-lg';

    document.getElementById('goal-move-modal').hidden = false;
    setTimeout(function () { document.getElementById('goal-move-amount').focus(); }, 30);
  }

  /* ========================================================================
     SISTEMA DE BLOQUEO CON PIN DE 4 NÚMEROS
     ======================================================================== */
  function showPinLockScreen() {
    pinLockInput = '';
    updatePinDots('pin-lock-dots', 0);
    document.getElementById('pin-lock-error').hidden = true;

    var hintBtn = document.getElementById('btn-show-pin-hint');
    var hintBox = document.getElementById('pin-hint-box');
    hintBox.hidden = true;
    hintBtn.hidden = !state.settings.pinHint;

    var name = state.settings.userName.trim();
    document.getElementById('pin-lock-subtitle').textContent = name
      ? 'Hola, ' + name + '. Escribe tu clave de 4 números para entrar.'
      : 'Escribe tu clave privada de 4 números para entrar.';

    document.documentElement.classList.add('pin-locked');
    var lockEl = document.getElementById('pin-lock-screen');
    lockEl.hidden = false;
    lockEl.scrollTop = 0;
  }

  function unlockWithPin() {
    document.documentElement.classList.remove('pin-locked');
    document.getElementById('pin-lock-screen').hidden = true;
    pinLockInput = '';
    if (!state.settings.onboarded) {
      showWelcomeScreen();
    } else {
      renderAll();
    }
  }

  function updatePinDots(containerId, count) {
    var wrap = document.getElementById(containerId);
    wrap.setAttribute('aria-label', 'Números escritos: ' + count + ' de 4');
    var dots = wrap.querySelectorAll('.pin-dot');
    for (var i = 0; i < dots.length; i++) {
      dots[i].classList.toggle('is-filled', i < count);
    }
  }

  function handlePinLockKey(key) {
    var err = document.getElementById('pin-lock-error');
    err.hidden = true;

    if (key === 'clear') {
      pinLockInput = '';
    } else if (key === 'back') {
      pinLockInput = pinLockInput.slice(0, -1);
    } else if (/^\d$/.test(key) && pinLockInput.length < 4) {
      pinLockInput += key;
    }

    updatePinDots('pin-lock-dots', pinLockInput.length);

    if (pinLockInput.length === 4) {
      var candidate = hashPin(pinLockInput, state.settings.pinSalt);
      if (candidate === state.settings.pinHash) {
        unlockWithPin();
      } else {
        err.textContent = 'Esa clave no es correcta. Inténtalo de nuevo.';
        err.hidden = false;
        pinLockInput = '';
        setTimeout(function () { updatePinDots('pin-lock-dots', 0); }, 200);
      }
    }
  }

  function openPinSetupModal() {
    pinSetupStep = 1;
    pinSetupFirst = '';
    pinSetupSecond = '';
    document.getElementById('pin-setup-title').textContent = state.settings.pinEnabled
      ? 'Cambiar clave secreta (4 números)'
      : 'Crear clave secreta (4 números)';
    document.getElementById('pin-setup-step-text').textContent = 'Paso 1 de 2: Pulsa los 4 números que quieras usar como clave.';
    document.getElementById('pin-setup-error').hidden = true;
    document.getElementById('pin-setup-keypad').hidden = false;
    document.getElementById('pin-setup-dots').hidden = false;
    document.getElementById('pin-hint-step').hidden = true;
    document.getElementById('pin-setup-hint').value = state.settings.pinHint || '';
    updatePinDots('pin-setup-dots', 0);
    document.getElementById('pin-setup-modal').hidden = false;
  }

  function handlePinSetupKey(key) {
    var err = document.getElementById('pin-setup-error');
    err.hidden = true;

    if (pinSetupStep === 1) {
      if (key === 'clear') pinSetupFirst = '';
      else if (key === 'back') pinSetupFirst = pinSetupFirst.slice(0, -1);
      else if (/^\d$/.test(key) && pinSetupFirst.length < 4) pinSetupFirst += key;

      updatePinDots('pin-setup-dots', pinSetupFirst.length);

      if (pinSetupFirst.length === 4) {
        pinSetupStep = 2;
        pinSetupSecond = '';
        setTimeout(function () {
          document.getElementById('pin-setup-step-text').textContent = 'Paso 2 de 2: Repite los mismos 4 números para confirmar.';
          updatePinDots('pin-setup-dots', 0);
        }, 180);
      }
    } else if (pinSetupStep === 2) {
      if (key === 'clear') pinSetupSecond = '';
      else if (key === 'back') pinSetupSecond = pinSetupSecond.slice(0, -1);
      else if (/^\d$/.test(key) && pinSetupSecond.length < 4) pinSetupSecond += key;

      updatePinDots('pin-setup-dots', pinSetupSecond.length);

      if (pinSetupSecond.length === 4) {
        if (pinSetupSecond === pinSetupFirst) {
          pinSetupStep = 3;
          document.getElementById('pin-setup-step-text').textContent = '¡Perfecto! Clave confirmada. Ahora puedes añadir una pista opcional.';
          document.getElementById('pin-setup-keypad').hidden = true;
          document.getElementById('pin-setup-dots').hidden = true;
          document.getElementById('pin-hint-step').hidden = false;
        } else {
          err.textContent = 'Los números no coinciden. Volvamos a empezar desde el paso 1.';
          err.hidden = false;
          pinSetupStep = 1;
          pinSetupFirst = '';
          pinSetupSecond = '';
          setTimeout(function () {
            document.getElementById('pin-setup-step-text').textContent = 'Paso 1 de 2: Pulsa los 4 números que quieras usar como clave.';
            updatePinDots('pin-setup-dots', 0);
          }, 250);
        }
      }
    }
  }

  /* ========================================================================
     COPIA DE SEGURIDAD (JSON) Y EXPORTACIÓN A EXCEL (CSV)
     ======================================================================== */
  function downloadBlob(filename, content, mimeType) {
    var blob = new Blob([content], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(function () {
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    }, 100);
  }

  function exportJsonBackup() {
    var payload = {
      app: 'MiHuchaClara',
      version: 1,
      exportedAt: new Date().toISOString(),
      data: state
    };
    var filename = 'mi-hucha-clara-copia-' + getTodayISO() + '.json';
    downloadBlob(filename, JSON.stringify(payload, null, 2), 'application/json;charset=utf-8');
    showToast('✓ Copia de seguridad guardada en tus Descargas.', false);
  }

  function sanitizeCsvCell(str) {
    var s = String(str == null ? '' : str);
    /* Proteger contra inyección de fórmulas en Excel */
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function exportCsvExcel() {
    if (state.transactions.length === 0) {
      showToast('Todavía no hay movimientos para exportar a Excel.', false);
      return;
    }

    var sorted = state.transactions.slice().sort(function (a, b) {
      return a.date < b.date ? 1 : (a.date > b.date ? -1 : 0);
    });

    var lines = ['Fecha;Tipo;Categoría;Descripción;Importe (€)'];
    sorted.forEach(function (t) {
      var meta = getCategoryMeta(t.category, t.type);
      var sign = t.type === 'income' ? '' : '-';
      var decStr = (t.amountCents / 100).toFixed(2).replace('.', ',');
      lines.push([
        sanitizeCsvCell(formatShortDate(t.date)),
        sanitizeCsvCell(t.type === 'income' ? 'Ingreso' : 'Gasto'),
        sanitizeCsvCell(meta.name),
        sanitizeCsvCell(t.note || meta.name),
        sanitizeCsvCell(sign + decStr)
      ].join(';'));
    });

    /* BOM UTF-8 para que Excel en España muestre tildes y € sin símbolos raros */
    var csvContent = '\uFEFF' + lines.join('\r\n');
    downloadBlob('mi-hucha-clara-gastos-' + getTodayISO() + '.csv', csvContent, 'text/csv;charset=utf-8');
    showToast('✓ Archivo para Excel descargado.', false);
  }

  function handleImportJsonFile(file) {
    if (!file) return;
    var reader = new FileReader();
    reader.onload = function () {
      try {
        var parsed = JSON.parse(String(reader.result || ''));
        var incoming = parsed && parsed.app === 'MiHuchaClara' && parsed.data ? parsed.data : parsed;
        if (!incoming || !Array.isArray(incoming.transactions) || !incoming.settings) {
          throw new Error('Formato no válido');
        }
        var clean = sanitizeState(incoming);
        clean.settings.onboarded = true;

        askConfirm(
          '¿Recuperar esta copia de seguridad?',
          'Se cargarán ' + clean.transactions.length + ' movimientos, ' + clean.goals.length + ' huchas y tus ajustes guardados. Sustituirá a lo que tienes ahora.',
          'Sí, recuperar copia',
          function () {
            takeUndoSnapshot();
            state = clean;
            saveState();
            applyFontSize(state.settings.fontSize);
            renderAll();
            showToast('✓ Copia de seguridad recuperada correctamente.', true);
          },
          false
        );
      } catch (e) {
        showToast('Ese archivo no es una copia válida de Mi Hucha Clara.', false);
      }
    };
    reader.readAsText(file);
  }

  /* ========================================================================
     PANTALLA DE BIENVENIDA (PRIMERA VEZ)
     ======================================================================== */
  function showWelcomeScreen() {
    var el = document.getElementById('welcome-screen');
    el.hidden = false;
    el.scrollTop = 0;
    updateWelcomePreview();
  }

  function updateWelcomePreview() {
    var inc = parseEuroToCents(document.getElementById('welcome-income').value) || 0;
    var sav = parseEuroToCents(document.getElementById('welcome-savings').value) || 0;
    var box = document.getElementById('welcome-preview');

    if (inc <= 0) {
      box.innerHTML = 'Puedes dejar estas cifras en blanco y ponerlas luego en <strong>Ahorro y Topes</strong>.';
      return;
    }

    var limit = Math.max(0, inc - sav);
    var perDay = Math.floor(limit / 30);
    if (sav >= inc) {
      box.innerHTML = '⚠️ El objetivo de ahorro es igual o mayor que tus ingresos. Prueba una cantidad menor para poder cubrir tus gastos.';
    } else {
      box.innerHTML =
        '✨ Con este plan, tu tope para gastar al mes será de <strong>' + formatEuros(limit) +
        '</strong> (unos <strong>' + formatEuros(perDay) + ' al día</strong>) y ahorrarás <strong>' + formatEuros(sav) + '</strong> cada mes.';
    }
  }

  /* ========================================================================
     EVENTOS DE TODA LA APLICACIÓN
     ======================================================================== */
  function bindEvents() {
    /* Bienvenida */
    document.getElementById('welcome-income').addEventListener('input', updateWelcomePreview);
    document.getElementById('welcome-savings').addEventListener('input', updateWelcomePreview);

    document.getElementById('welcome-form').addEventListener('submit', function (e) {
      e.preventDefault();
      var name = document.getElementById('welcome-name').value.trim().slice(0, 40);
      var inc = parseEuroToCents(document.getElementById('welcome-income').value) || 0;
      var sav = parseEuroToCents(document.getElementById('welcome-savings').value) || 0;
      var limit = inc > 0 ? Math.max(0, inc - sav) : 0;

      state.isDemo = false;
      state.settings.onboarded = true;
      state.settings.userName = name;
      state.settings.monthlyIncomeCents = inc;
      state.settings.monthlySavingsGoalCents = sav;
      state.settings.monthlyLimitCents = limit;

      saveState();
      document.getElementById('welcome-screen').hidden = true;
      renderAll();
      showToast('¡Listo! Ya puedes apuntar tu primer gasto o ingreso.', false);
    });

    document.getElementById('btn-welcome-demo').addEventListener('click', function () {
      state = buildDemoState(false);
      saveState();
      document.getElementById('welcome-screen').hidden = true;
      selectedMonth = getCurrentMonthKey();
      renderAll();
      showToast('👀 Datos de ejemplo cargados. Explora libremente.', false);
    });

    /* Botón limpiar datos de ejemplo */
    document.getElementById('btn-clear-demo').addEventListener('click', function () {
      askConfirm(
        '¿Empezar con tus datos reales?',
        'Se quitarán los gastos de ejemplo para que puedas usar tu cuaderno limpio desde cero.',
        'Sí, empezar de cero',
        function () {
          var font = state.settings.fontSize;
          var pinKeep = {
            pinEnabled: state.settings.pinEnabled,
            pinHash: state.settings.pinHash,
            pinSalt: state.settings.pinSalt,
            pinHint: state.settings.pinHint
          };
          state = createEmptyState();
          state.settings.fontSize = font;
          state.settings.pinEnabled = pinKeep.pinEnabled;
          state.settings.pinHash = pinKeep.pinHash;
          state.settings.pinSalt = pinKeep.pinSalt;
          state.settings.pinHint = pinKeep.pinHint;
          saveState();
          showWelcomeScreen();
        },
        false
      );
    });

    /* Navegación (escritorio y móvil) */
    document.querySelectorAll('[data-view]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        switchView(btn.getAttribute('data-view'));
      });
    });

    /* Tamaño de letra */
    document.querySelectorAll('[data-set-font]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        applyFontSize(btn.getAttribute('data-set-font'));
      });
    });

    /* Botones de privacidad/bloqueo en cabecera */
    document.getElementById('btn-header-lock').addEventListener('click', showPinLockScreen);
    document.getElementById('btn-header-privacy').addEventListener('click', function () {
      switchView('ajustes');
    });

    /* Selector de mes */
    document.querySelectorAll('[data-month-shift]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var delta = Number(btn.getAttribute('data-month-shift'));
        selectedMonth = shiftMonthKey(selectedMonth, delta);
        renderAll();
      });
    });

    document.querySelectorAll('[data-month-today]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        selectedMonth = getCurrentMonthKey();
        renderAll();
      });
    });

    /* Abrir modal de gasto o ingreso */
    document.getElementById('btn-add-expense').addEventListener('click', function () { openTxModal('expense'); });
    document.getElementById('btn-add-income').addEventListener('click', function () { openTxModal('income'); });
    document.querySelectorAll('[data-open-tx]').forEach(function (btn) {
      btn.addEventListener('click', function () { openTxModal(btn.getAttribute('data-open-tx')); });
    });

    /* Botón Ver todos los movimientos desde Inicio */
    document.getElementById('btn-go-all-tx').addEventListener('click', function () {
      filterType = 'all';
      filterCategory = 'all';
      filterSearch = '';
      document.getElementById('filter-search').value = '';
      switchView('movimientos');
    });

    /* Aplicar gastos fijos */
    document.getElementById('btn-apply-fixed-banner').addEventListener('click', applyPendingFixedBills);
    document.getElementById('btn-apply-fixed-page').addEventListener('click', applyPendingFixedBills);

    /* Imprimir mes */
    document.getElementById('btn-print-month').addEventListener('click', function () {
      window.print();
    });

    /* Filtros de Mis Gastos */
    document.querySelectorAll('[data-filter-type]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        filterType = btn.getAttribute('data-filter-type');
        renderMovimientos();
      });
    });

    document.getElementById('filter-category').addEventListener('change', function (e) {
      filterCategory = e.target.value;
      renderMovimientos();
    });

    document.getElementById('filter-search').addEventListener('input', function (e) {
      filterSearch = e.target.value;
      renderMovimientos();
    });

    document.getElementById('btn-reset-filters').addEventListener('click', function () {
      filterType = 'all';
      filterCategory = 'all';
      filterSearch = '';
      document.getElementById('filter-search').value = '';
      renderMovimientos();
    });

    /* Formulario de transacción */
    document.getElementById('tx-form').addEventListener('submit', handleTxSubmit);

    document.querySelectorAll('[data-quick-amount]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        document.getElementById('tx-amount').value = btn.getAttribute('data-quick-amount');
        document.getElementById('tx-amount-error').hidden = true;
      });
    });

    document.querySelectorAll('[data-date-preset]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var preset = btn.getAttribute('data-date-preset');
        if (preset === 'today') setTxDateUI(getTodayISO());
        else if (preset === 'yesterday') setTxDateUI(getYesterdayISO());
        else {
          document.querySelectorAll('[data-date-preset]').forEach(function (b) {
            b.classList.toggle('is-active', b.getAttribute('data-date-preset') === 'other');
          });
          document.getElementById('tx-date-custom-wrap').hidden = false;
          document.getElementById('tx-date').focus();
        }
      });
    });

    /* Plan mensual (Ahorro y Topes) */
    document.getElementById('btn-calc-limit').addEventListener('click', function () {
      var inc = parseEuroToCents(document.getElementById('plan-income').value) || 0;
      var sav = parseEuroToCents(document.getElementById('plan-savings').value) || 0;
      var suggested = Math.max(0, inc - sav);
      document.getElementById('plan-limit').value = centsToInput(suggested);
    });

    document.getElementById('plan-form').addEventListener('submit', function (e) {
      e.preventDefault();
      var inc = parseEuroToCents(document.getElementById('plan-income').value) || 0;
      var sav = parseEuroToCents(document.getElementById('plan-savings').value) || 0;
      var lim = parseEuroToCents(document.getElementById('plan-limit').value) || 0;

      if (lim === 0 && inc > 0) {
        lim = Math.max(0, inc - sav);
      }

      takeUndoSnapshot();
      state.settings.monthlyIncomeCents = inc;
      state.settings.monthlySavingsGoalCents = sav;
      state.settings.monthlyLimitCents = lim;
      saveState();
      renderAll();
      showToast('✓ Tu plan mensual se ha guardado.', true);
    });

    /* Guardar topes por categoría */
    document.getElementById('btn-save-cat-limits').addEventListener('click', function () {
      takeUndoSnapshot();
      var nextLimits = {};
      document.querySelectorAll('[data-cat-limit-input]').forEach(function (inp) {
        var catId = inp.getAttribute('data-cat-limit-input');
        var val = parseEuroToCents(inp.value);
        if (val && val > 0) nextLimits[catId] = val;
      });
      state.categoryLimits = nextLimits;
      saveState();
      renderAll();
      showToast('✓ Topes por categoría guardados.', true);
    });

    /* Añadir gasto fijo */
    document.getElementById('fixed-bill-form').addEventListener('submit', function (e) {
      e.preventDefault();
      var name = document.getElementById('fixed-name').value.trim().slice(0, 60);
      var amt = parseEuroToCents(document.getElementById('fixed-amount').value);
      var cat = document.getElementById('fixed-category').value;

      if (!name || !amt || amt <= 0) {
        showToast('Escribe el nombre del recibo y su importe en euros.', false);
        return;
      }

      takeUndoSnapshot();
      state.fixedBills.push({ id: randomId('fix'), name: name, amountCents: amt, category: cat });
      saveState();
      document.getElementById('fixed-name').value = '';
      document.getElementById('fixed-amount').value = '';
      renderAll();
      showToast('✓ Gasto fijo guardado: ' + name + ' (' + formatEuros(amt) + ').', true);
    });

    /* Huchas: nueva y formulario */
    document.getElementById('btn-new-goal').addEventListener('click', function () { openGoalModal(null); });

    document.querySelectorAll('[data-goal-emoji]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        selectedGoalEmoji = btn.getAttribute('data-goal-emoji');
        document.querySelectorAll('[data-goal-emoji]').forEach(function (b) {
          b.classList.toggle('is-active', b === btn);
        });
      });
    });

    document.getElementById('goal-form').addEventListener('submit', function (e) {
      e.preventDefault();
      var id = document.getElementById('goal-id').value;
      var name = document.getElementById('goal-name').value.trim().slice(0, 50);
      var target = parseEuroToCents(document.getElementById('goal-target').value);
      var saved = parseEuroToCents(document.getElementById('goal-saved').value) || 0;
      var err = document.getElementById('goal-error');
      err.hidden = true;

      if (!name || !target || target <= 0) {
        err.textContent = 'Escribe un nombre y cuánto dinero quieres juntar (mayor que 0 €).';
        err.hidden = false;
        return;
      }

      takeUndoSnapshot();
      if (id) {
        for (var i = 0; i < state.goals.length; i++) {
          if (state.goals[i].id === id) {
            state.goals[i].name = name;
            state.goals[i].targetCents = target;
            state.goals[i].savedCents = saved;
            state.goals[i].emoji = selectedGoalEmoji;
            break;
          }
        }
      } else {
        state.goals.push({
          id: randomId('goal'),
          name: name,
          emoji: selectedGoalEmoji,
          targetCents: target,
          savedCents: saved
        });
      }
      saveState();
      closeModal('goal-modal');
      renderAll();
      showToast('✓ Hucha «' + name + '» guardada.', true);
    });

    document.querySelectorAll('[data-goal-quick]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        document.getElementById('goal-move-amount').value = btn.getAttribute('data-goal-quick');
      });
    });

    document.getElementById('goal-move-form').addEventListener('submit', function (e) {
      e.preventDefault();
      var id = document.getElementById('goal-move-id').value;
      var dir = document.getElementById('goal-move-dir').value;
      var amt = parseEuroToCents(document.getElementById('goal-move-amount').value);
      var err = document.getElementById('goal-move-error');
      err.hidden = true;

      if (!amt || amt <= 0) {
        err.textContent = 'Escribe una cantidad en euros mayor que 0.';
        err.hidden = false;
        return;
      }

      var goal = state.goals.find(function (g) { return g.id === id; });
      if (!goal) return;

      takeUndoSnapshot();
      if (dir === 'add') {
        goal.savedCents += amt;
      } else {
        goal.savedCents = Math.max(0, goal.savedCents - amt);
      }

      saveState();
      closeModal('goal-move-modal');
      renderAll();
      showToast(
        dir === 'add'
          ? '🐷 ¡Genial! Has metido ' + formatEuros(amt) + ' en «' + goal.name + '».'
          : 'Has sacado ' + formatEuros(amt) + ' de «' + goal.name + '».',
        true
      );
    });

    /* Lista Lo pienso 2 días */
    document.getElementById('wish-form').addEventListener('submit', function (e) {
      e.preventDefault();
      var name = document.getElementById('wish-name').value.trim().slice(0, 70);
      var amt = parseEuroToCents(document.getElementById('wish-amount').value);
      if (!name || !amt || amt <= 0) {
        showToast('Escribe qué quieres comprar y cuánto cuesta en euros.', false);
        return;
      }
      takeUndoSnapshot();
      state.wishes.unshift({ id: randomId('wish'), name: name, amountCents: amt, createdAt: Date.now() });
      saveState();
      document.getElementById('wish-name').value = '';
      document.getElementById('wish-amount').value = '';
      renderAll();
      showToast('⏳ Apuntado en «Lo pienso 2 días». ¡Buena decisión esperar!', true);
    });

    /* Perfil (nombre) */
    document.getElementById('profile-form').addEventListener('submit', function (e) {
      e.preventDefault();
      state.settings.userName = document.getElementById('settings-name').value.trim().slice(0, 40);
      saveState();
      renderAll();
      showToast('✓ Nombre guardado.', false);
    });

    /* Copias de seguridad y Excel */
    document.getElementById('btn-export-json').addEventListener('click', exportJsonBackup);
    document.getElementById('btn-export-csv').addEventListener('click', exportCsvExcel);
    document.getElementById('input-import-json').addEventListener('change', function (e) {
      var file = e.target.files && e.target.files[0];
      e.target.value = '';
      handleImportJsonFile(file);
    });

    /* Cargar demo / borrar todo en Ajustes */
    document.getElementById('btn-load-demo-settings').addEventListener('click', function () {
      askConfirm(
        '¿Cargar un mes de ejemplo?',
        'Esto sustituirá los datos actuales por un mes ficticio de prueba. Si ya tienes datos reales, guarda primero una copia de seguridad.',
        'Sí, cargar ejemplo',
        function () {
          takeUndoSnapshot();
          state = buildDemoState(true);
          saveState();
          selectedMonth = getCurrentMonthKey();
          switchView('inicio');
          showToast('👀 Datos de ejemplo cargados.', true);
        },
        false
      );
    });

    document.getElementById('btn-reset-all').addEventListener('click', function () {
      askConfirm(
        '¿Borrar todos tus datos?',
        'Se eliminarán todos tus gastos, ingresos, huchas y ajustes de este dispositivo. Esta acción borra todo el cuaderno.',
        'Sí, borrar todo',
        function () {
          localStorage.removeItem(STORAGE_KEY);
          lastUndoSnapshot = null;
          state = createEmptyState();
          document.documentElement.classList.remove('pin-locked');
          document.documentElement.setAttribute('data-font-size', 'normal');
          showWelcomeScreen();
          showToast('Cuaderno limpiado. Puedes empezar de cero.', false);
        },
        true
      );
    });

    /* Teclados del PIN */
    document.getElementById('pin-lock-keypad').addEventListener('click', function (e) {
      var btn = e.target.closest('[data-pin-key]');
      if (btn) handlePinLockKey(btn.getAttribute('data-pin-key'));
    });

    document.getElementById('btn-show-pin-hint').addEventListener('click', function () {
      var box = document.getElementById('pin-hint-box');
      box.textContent = 'Tu pista: ' + state.settings.pinHint;
      box.hidden = false;
    });

    document.getElementById('pin-setup-keypad').addEventListener('click', function (e) {
      var btn = e.target.closest('[data-setup-key]');
      if (btn) handlePinSetupKey(btn.getAttribute('data-setup-key'));
    });

    document.getElementById('btn-confirm-pin-setup').addEventListener('click', function () {
      var salt = randomId('salt');
      state.settings.pinSalt = salt;
      state.settings.pinHash = hashPin(pinSetupFirst, salt);
      state.settings.pinHint = document.getElementById('pin-setup-hint').value.trim().slice(0, 60);
      state.settings.pinEnabled = true;
      saveState();
      closeModal('pin-setup-modal');
      renderAll();
      showToast('🔒 Clave secreta de 4 números activada.', false);
    });

    /* Confirmación y cierre de modales */
    document.getElementById('confirm-cancel-btn').addEventListener('click', function () {
      confirmCallback = null;
      closeModal('confirm-modal');
    });

    document.getElementById('confirm-ok-btn').addEventListener('click', function () {
      var cb = confirmCallback;
      confirmCallback = null;
      closeModal('confirm-modal');
      if (typeof cb === 'function') cb();
    });

    document.querySelectorAll('[data-close-modal]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        closeModal(btn.getAttribute('data-close-modal'));
      });
    });

    document.querySelectorAll('.modal-backdrop').forEach(function (backdrop) {
      backdrop.addEventListener('click', function (e) {
        if (e.target === backdrop) backdrop.hidden = true;
      });
    });

    document.getElementById('toast-undo-btn').addEventListener('click', performUndo);

    /* Delegación de clics dinámicos en listas y ajustes */
    document.body.addEventListener('click', function (e) {
      var target = e.target;

      /* Saltar a una vista desde enlaces internos */
      var jumpView = target.closest('[data-jump-view]');
      if (jumpView) {
        switchView(jumpView.getAttribute('data-jump-view'));
        return;
      }

      /* Saltar a una categoría desde el desglose de Inicio */
      var jumpCat = target.closest('[data-jump-category]');
      if (jumpCat) {
        filterType = 'expense';
        filterCategory = jumpCat.getAttribute('data-jump-category');
        filterSearch = '';
        document.getElementById('filter-search').value = '';
        switchView('movimientos');
        return;
      }

      /* Elegir categoría en el modal */
      var pickCat = target.closest('[data-pick-cat]');
      if (pickCat) {
        selectedTxCategory = pickCat.getAttribute('data-pick-cat');
        var txType = document.getElementById('tx-type').value;
        renderTxCategoryPicker(txType === 'income' ? INCOME_CATEGORIES : EXPENSE_CATEGORIES);
        document.getElementById('tx-cat-error').hidden = true;
        return;
      }

      /* Editar movimiento */
      var editTxBtn = target.closest('[data-edit-tx]');
      if (editTxBtn) {
        var id = editTxBtn.getAttribute('data-edit-tx');
        var tx = state.transactions.find(function (item) { return item.id === id; });
        if (tx) openTxModal(tx.type, tx);
        return;
      }

      /* Borrar movimiento */
      var delTxBtn = target.closest('[data-delete-tx]');
      if (delTxBtn) {
        var delId = delTxBtn.getAttribute('data-delete-tx');
        var item = state.transactions.find(function (t) { return t.id === delId; });
        if (!item) return;
        var meta = getCategoryMeta(item.category, item.type);
        var label = (item.note || meta.name) + ' (' + formatEuros(item.amountCents) + ')';
        askConfirm(
          '¿Borrar este apunte?',
          'Vas a borrar «' + label + '». Si te arrepientes podrás pulsar Deshacer.',
          'Sí, borrar',
          function () {
            takeUndoSnapshot();
            state.transactions = state.transactions.filter(function (t) { return t.id !== delId; });
            saveState();
            renderAll();
            showToast('Apunte borrado: ' + label, true);
          },
          true
        );
        return;
      }

      /* Borrar gasto fijo */
      var delFixBtn = target.closest('[data-delete-fixed]');
      if (delFixBtn) {
        var fixId = delFixBtn.getAttribute('data-delete-fixed');
        takeUndoSnapshot();
        state.fixedBills = state.fixedBills.filter(function (f) { return f.id !== fixId; });
        saveState();
        renderAll();
        showToast('Gasto fijo quitado de la lista.', true);
        return;
      }

      /* Meter/sacar dinero de hucha */
      var moveGoalBtn = target.closest('[data-goal-move]');
      if (moveGoalBtn) {
        openGoalMoveModal(moveGoalBtn.getAttribute('data-goal-id'), moveGoalBtn.getAttribute('data-goal-move'));
        return;
      }

      /* Editar hucha */
      var editGoalBtn = target.closest('[data-edit-goal]');
      if (editGoalBtn) {
        var gId = editGoalBtn.getAttribute('data-edit-goal');
        var goal = state.goals.find(function (g) { return g.id === gId; });
        if (goal) openGoalModal(goal);
        return;
      }

      /* Borrar hucha */
      var delGoalBtn = target.closest('[data-delete-goal]');
      if (delGoalBtn) {
        var dgId = delGoalBtn.getAttribute('data-delete-goal');
        var dGoal = state.goals.find(function (g) { return g.id === dgId; });
        if (!dGoal) return;
        askConfirm(
          '¿Borrar esta hucha?',
          'Se borrará la hucha «' + dGoal.name + '».',
          'Sí, borrar hucha',
          function () {
            takeUndoSnapshot();
            state.goals = state.goals.filter(function (g) { return g.id !== dgId; });
            saveState();
            renderAll();
            showToast('Hucha borrada.', true);
          },
          true
        );
        return;
      }

      /* Lista Lo pienso 2 días: NO lo compro (¡Ahorro!) */
      var skipWishBtn = target.closest('[data-wish-skip]');
      if (skipWishBtn) {
        var wId = skipWishBtn.getAttribute('data-wish-skip');
        var wish = state.wishes.find(function (w) { return w.id === wId; });
        if (!wish) return;
        takeUndoSnapshot();
        state.wishSavedTotalCents += wish.amountCents;
        state.wishes = state.wishes.filter(function (w) { return w.id !== wId; });
        saveState();
        renderAll();
        showToast('🎉 ¡Bravo! Has ahorrado ' + formatEuros(wish.amountCents) + ' al no comprar «' + wish.name + '».', true);
        return;
      }

      /* Lista Lo pienso 2 días: SÍ lo compro */
      var buyWishBtn = target.closest('[data-wish-buy]');
      if (buyWishBtn) {
        var bwId = buyWishBtn.getAttribute('data-wish-buy');
        var bWish = state.wishes.find(function (w) { return w.id === bwId; });
        if (!bWish) return;
        takeUndoSnapshot();
        state.transactions.push({
          id: randomId('tx'),
          type: 'expense',
          amountCents: bWish.amountCents,
          category: 'regalos',
          note: bWish.name,
          date: getTodayISO(),
          fixedBillId: '',
          createdAt: Date.now()
        });
        state.wishes = state.wishes.filter(function (w) { return w.id !== bwId; });
        selectedMonth = getCurrentMonthKey();
        saveState();
        renderAll();
        showToast('✓ Apuntado como gasto de hoy: ' + bWish.name + ' (' + formatEuros(bWish.amountCents) + ').', true);
        return;
      }

      /* Botón instalar app en Ajustes */
      if (target.id === 'btn-settings-install-pwa') {
        triggerMobileInstall();
        return;
      }

      /* Botones dinámicos de PIN en Ajustes */
      if (target.id === 'btn-settings-enable-pin' || target.id === 'btn-settings-change-pin') {
        openPinSetupModal();
        return;
      }
      if (target.id === 'btn-settings-lock-now') {
        showPinLockScreen();
        return;
      }
      if (target.id === 'btn-settings-remove-pin') {
        askConfirm(
          '¿Quitar la clave secreta?',
          'Si la quitas, cualquiera que abra esta página en este aparato podrá entrar sin poner los 4 números.',
          'Sí, quitar clave',
          function () {
            state.settings.pinEnabled = false;
            state.settings.pinHash = '';
            state.settings.pinSalt = '';
            state.settings.pinHint = '';
            saveState();
            renderAll();
            showToast('Clave secreta desactivada.', false);
          },
          true
        );
      }
    });

    /* Instalación PWA (Samsung / Android) */
    document.getElementById('btn-install-banner').addEventListener('click', triggerMobileInstall);
    document.getElementById('btn-dismiss-install').addEventListener('click', function () {
      installBannerDismissed = true;
      updateInstallUI();
    });

    window.addEventListener('beforeinstallprompt', function (e) {
      e.preventDefault();
      deferredInstallPrompt = e;
      updateInstallUI();
    });

    window.addEventListener('appinstalled', function () {
      deferredInstallPrompt = null;
      installBannerDismissed = true;
      updateInstallUI();
      showToast('✅ Mi Hucha Clara ya está en tu pantalla de inicio.', false);
    });

    /* Bloqueo automático si deja el móvil bloqueado o cambia de app más de 2 minutos */
    document.addEventListener('visibilitychange', function () {
      if (!state.settings.pinEnabled || !state.settings.pinHash) return;
      if (document.hidden) {
        hiddenAtTimestamp = Date.now();
      } else if (hiddenAtTimestamp > 0) {
        var elapsed = Date.now() - hiddenAtTimestamp;
        hiddenAtTimestamp = 0;
        if (elapsed >= 2 * 60 * 1000) {
          showPinLockScreen();
        }
      }
    });

    /* Teclado físico para PIN y tecla Escape para modales */
    document.addEventListener('keydown', function (e) {
      var lockScreen = document.getElementById('pin-lock-screen');
      if (!lockScreen.hidden) {
        if (/^\d$/.test(e.key)) {
          e.preventDefault();
          handlePinLockKey(e.key);
        } else if (e.key === 'Backspace') {
          e.preventDefault();
          handlePinLockKey('back');
        }
        return;
      }

      var setupModal = document.getElementById('pin-setup-modal');
      if (!setupModal.hidden && pinSetupStep < 3) {
        if (/^\d$/.test(e.key)) {
          e.preventDefault();
          handlePinSetupKey(e.key);
        } else if (e.key === 'Backspace') {
          e.preventDefault();
          handlePinSetupKey('back');
        }
      }

      if (e.key === 'Escape') {
        ['confirm-modal', 'tx-modal', 'goal-modal', 'goal-move-modal', 'pin-setup-modal'].forEach(closeModal);
      }
    });
  }

  /* ========================================================================
     ARRANQUE INICIAL
     ======================================================================== */
  function init() {
    applyFontSize(state.settings.fontSize);
    bindEvents();

    /* Pedir al móvil (Samsung/Android) que proteja los datos guardados frente a limpiezas automáticas */
    if (navigator.storage && typeof navigator.storage.persist === 'function') {
      navigator.storage.persist().catch(function () { /* opcional */ });
    }

    /* Registrar Service Worker solo cuando se abra mediante servidor HTTP/HTTPS */
    if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
      navigator.serviceWorker.register('./sw.js').catch(function () { /* opcional */ });
    }

    updateInstallUI();

    if (state.settings.pinEnabled && state.settings.pinHash) {
      showPinLockScreen();
    } else if (!state.settings.onboarded) {
      showWelcomeScreen();
    } else {
      renderAll();
    }
  }

  init();
})();
