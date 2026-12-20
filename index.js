const express = require('express');
const admin = require('firebase-admin');
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

// ترويسات أمان HTTP قياسية
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

// التقاط الـ rawBody قبل التحليل للتحقق الصارم من توقيع HMAC-SHA256 لـ Mooffers
app.use(express.json({
  limit: '50kb',
  verify: (req, res, buf) => {
    req.rawBody = buf;
  },
}));
app.use(express.urlencoded({ extended: false, limit: '50kb' }));

// معالجة أخطاء Body/JSON التالف بدون كشف تفاصيل السيرفر
app.use((err, req, res, next) => {
  if (err && (err.type === 'entity.parse.failed' || err.type === 'entity.too.large')) {
    return res.status(400).json({ success: false, error: 'INVALID_REQUEST_BODY' });
  }
  return next(err);
});

// تهيئة Firebase Admin بأمان
if (process.env.FIREBASE_SERVICE_ACCOUNT) {
  try {
    const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount),
    });
  } catch (err) {
    console.error('❌ Invalid FIREBASE_SERVICE_ACCOUNT JSON format!');
    process.exit(1);
  }
} else {
  console.error('❌ FIREBASE_SERVICE_ACCOUNT environment variable is missing!');
  process.exit(1);
}

const db = admin.firestore();

const MAX_SINGLE_REWARD = 500000;
const MIN_OFFER_COINS_FOR_CHALLENGE = 100;             // حد أدنى 100 عملة للعرض (500+ قبل منح مكافأة 300)
const DAILY_COOLDOWN_MS = 24 * 60 * 60 * 1000;         // 24 ساعة للعجلة والبطاقة
const SUPPORT_TICKET_COOLDOWN_MS = 24 * 60 * 60 * 1000; // مهلة 24 ساعة بين تذاكر الدعم حتى بعد الإغلاق
const MAX_REFERRAL_CLAIMS_PER_IP_DAY = 10;             // متوازن لشبكات 4G المشتركة (CGNAT) مع بقاء حماية deviceId والإيميل

// ثوابت نظام الجواهر وعضوية VIP الذهبي (مفصولة كلياً عن عملات السحب لحماية AdMob)
const VIP_GEMS_PER_AD = 5;
const VIP_GOLD_COST_GEMS = 5000;
const VIP_DAILY_AD_CAP = 15;
const VIP_AD_COOLDOWN_MS = 3 * 60 * 1000;              // 3 دقائق (180 ثانية)

// قائمة UIDs مستثناة من حظر الـ VPN (مفيدة لحساب المطوّر أثناء الاختبار عبر Render Env)
const VPN_EXEMPT_UIDS = new Set(
  String(process.env.VPN_EXEMPT_UIDS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
);

// ذاكرة مؤقتة آمنة لتخزين فحص الـ IP (الدولة + كشف VPN/Proxy/Tor/Datacenter)
const ipIntelCache = new Map();
const IP_INTEL_CACHE_MAX = 5000;
const IP_INTEL_TTL_MS = 60 * 60 * 1000;                // ساعة واحدة للنتائج الناجحة
const IP_INTEL_NEG_TTL_MS = 10 * 60 * 1000;            // 10 دقائق عند فشل الاستعلام الخارجي

// كاش أكواد الإحالة ونظام التجميع الذكي لمكافآت صاحب الكود (يتحمّل آلاف/ملايين الإحالات بدون تصادم Firestore)
const referralCodeCache = new Map();
const REFERRAL_CODE_CACHE_MAX = 2000;
const REFERRAL_CODE_CACHE_TTL_MS = 2 * 60 * 1000;      // دقيقتان

const pendingReferrerCredits = new Map();
let referrerFlushTimer = null;
let referrerFlushPromise = null;

// جوائز واحتمالات عجلة الحظ (مجموع الأوزان = 10000)
const WHEEL_PRIZES = [2, 5, 8, 15, 25, 50, 100, 500];
const WHEEL_WEIGHTS = [5000, 3500, 1200, 150, 80, 50, 18, 2];

// جوائز واحتمالات بطاقة المسح (مجموع الأوزان = 1000)
const SCRATCH_PRIZES = [5, 10, 20, 50, 100, 250];
const SCRATCH_WEIGHTS = [400, 300, 150, 100, 40, 10];

// كتالوج الجوائز الرسمي على السيرفر (الأكواد والبطاقات تُسلّم مباشرةً داخل المخزون في التطبيق، وPayPal فقط يتطلب بريداً)
const REWARDS_CATALOG = Object.freeze({
  google_play_10: Object.freeze({ title: 'Google Play $10', cost: 130000, category: 'Google Play', imageUrl: 'assets/images/google_play.jpg', requiresEmail: false }),
  google_play_20: Object.freeze({ title: 'Google Play $20', cost: 250000, category: 'Google Play', imageUrl: 'assets/images/google_play.jpg', requiresEmail: false }),
  amazon_20:      Object.freeze({ title: 'Amazon $20', cost: 250000, category: 'Amazon', imageUrl: 'assets/images/amazon.png', requiresEmail: false }),
  visa_3:         Object.freeze({ title: 'Visa Gift Card $3', cost: 39000, category: 'Visa', imageUrl: 'assets/images/visa.png', requiresEmail: false }),
  visa_8:         Object.freeze({ title: 'Visa Gift Card $8', cost: 104000, category: 'Visa', imageUrl: 'assets/images/visa.png', requiresEmail: false }),
  visa_10:        Object.freeze({ title: 'Visa Gift Card $10', cost: 130000, category: 'Visa', imageUrl: 'assets/images/visa.png', requiresEmail: false }),
  paypal_10:      Object.freeze({ title: 'PayPal $10', cost: 130000, category: 'PayPal', imageUrl: 'assets/images/paypal.jpg', requiresEmail: true }),
  paypal_15:      Object.freeze({ title: 'PayPal $15', cost: 195000, category: 'PayPal', imageUrl: 'assets/images/paypal.jpg', requiresEmail: true }),
  paypal_20:      Object.freeze({ title: 'PayPal $20', cost: 250000, category: 'PayPal', imageUrl: 'assets/images/paypal.jpg', requiresEmail: true }),
  paypal_30:      Object.freeze({ title: 'PayPal $30', cost: 375000, category: 'PayPal', imageUrl: 'assets/images/paypal.jpg', requiresEmail: true }),
  ff110:          Object.freeze({ title: '110 Free Fire Diamonds', cost: 13000, category: 'Free Fire', imageUrl: 'assets/images/freefire.jpg', requiresEmail: false }),
  ff220:          Object.freeze({ title: '220 Free Fire Diamonds', cost: 26000, category: 'Free Fire', imageUrl: 'assets/images/freefire.jpg', requiresEmail: false }),
  ff310:          Object.freeze({ title: '310 Free Fire Diamonds', cost: 39000, category: 'Free Fire', imageUrl: 'assets/images/freefire.jpg', requiresEmail: false }),
  ff520:          Object.freeze({ title: '520 Free Fire Diamonds', cost: 65000, category: 'Free Fire', imageUrl: 'assets/images/freefire.jpg', requiresEmail: false }),
  pubg60:         Object.freeze({ title: '60 PUBG Mobile UC', cost: 13000, category: 'PUBG Mobile', imageUrl: 'assets/images/pubg.jpg', requiresEmail: false }),
  pubg325:        Object.freeze({ title: '325 PUBG Mobile UC', cost: 65000, category: 'PUBG Mobile', imageUrl: 'assets/images/pubg.jpg', requiresEmail: false }),
  pubg660:        Object.freeze({ title: '660 PUBG Mobile UC', cost: 130000, category: 'PUBG Mobile', imageUrl: 'assets/images/pubg.jpg', requiresEmail: false }),
});

// محددات الطلبات:
const postbackLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 240,
  standardHeaders: true,
  legacyHeaders: false,
  message: 'Too many requests',
});

const preAuthIpLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 180,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, error: 'TOO_MANY_REQUESTS' },
});

const userApiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  keyGenerator: (req) => `uid:${req.uid}`,
  standardHeaders: true,
  legacyHeaders: false,
  message: { success: false, error: 'TOO_MANY_REQUESTS' },
});

const CONTROL_CHARS_REGEX = /[\x00-\x1F\x7F]+/g;
const MESSAGE_CONTROL_CHARS_REGEX = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/g;
const UNREPLACED_MACRO_REGEX = /^(\{\{?[a-zA-Z0-9_.-]+\}?\}|\[[a-zA-Z0-9_.-]+\]|%[a-zA-Z0-9_.-]+%)$/;
const ISO_COUNTRY_REGEX = /^[A-Z]{2}$/;
const DEVICE_ID_REGEX = /^[a-zA-Z0-9_-]{8,128}$/;

// مقارنة آمنة زمنياً بدون تسريب طول كلمة السر
function isValidSecret(provided, expected) {
  if (!provided || !expected) return false;
  const a = crypto.createHash('sha256').update(String(provided)).digest();
  const b = crypto.createHash('sha256').update(String(expected)).digest();
  return crypto.timingSafeEqual(a, b);
}

// التحقق الصارم من توقيع Mooffers (HMAC-SHA256)
function verifyMooffersSignature(req, secrets) {
  const alg = String(req.header('X-Callback-Sign-Alg') || '').trim().toUpperCase();
  const providedSig = String(req.header('X-Callback-Signature') || '').trim().toLowerCase();

  if (alg !== 'HMAC-SHA256' || !/^[0-9a-f]{64}$/.test(providedSig)) {
    return false;
  }

  const providedBuf = Buffer.from(providedSig, 'utf8');
  const candidateInputs = [];

  if (req.method === 'POST') {
    if (!Buffer.isBuffer(req.rawBody)) return false;
    candidateInputs.push(req.rawBody);
  } else if (req.method === 'GET') {
    const host = req.get('host');
    if (!host) return false;
    const httpsUrl = `https://${host}${req.originalUrl}`;
    candidateInputs.push(httpsUrl);
    const protoUrl = `${req.protocol}://${host}${req.originalUrl}`;
    if (protoUrl !== httpsUrl) {
      candidateInputs.push(protoUrl);
    }
  } else {
    return false;
  }

  for (const secret of secrets) {
    if (!secret) continue;
    for (const input of candidateInputs) {
      const expectedHex = crypto
        .createHmac('sha256', secret)
        .update(input)
        .digest('hex')
        .toLowerCase();
      const expectedBuf = Buffer.from(expectedHex, 'utf8');
      if (
        expectedBuf.length === providedBuf.length &&
        crypto.timingSafeEqual(expectedBuf, providedBuf)
      ) {
        return true;
      }
    }
  }

  return false;
}

function getSafeBody(req) {
  return req.body && typeof req.body === 'object' && !Array.isArray(req.body)
    ? req.body
    : {};
}

function getQueryString(value) {
  if (Array.isArray(value)) return String(value[0] || '').trim();
  if (value === undefined || value === null) return '';
  return String(value).trim();
}

function getParam(req, ...keys) {
  const query = req.query || {};
  const body = getSafeBody(req);
  for (const key of keys) {
    const fromQuery = getQueryString(query[key]);
    if (fromQuery) return fromQuery;
    const fromBody = getQueryString(body[key]);
    if (fromBody) return fromBody;
  }
  return '';
}

function getNonMacroParam(req, ...keys) {
  const query = req.query || {};
  const body = getSafeBody(req);
  for (const key of keys) {
    const fromQuery = getQueryString(query[key]);
    if (fromQuery && !UNREPLACED_MACRO_REGEX.test(fromQuery)) return fromQuery;
    const fromBody = getQueryString(body[key]);
    if (fromBody && !UNREPLACED_MACRO_REGEX.test(fromBody)) return fromBody;
  }
  return '';
}

function getClientIp(req) {
  const cfIp = String(req.header('cf-connecting-ip') || '').trim();
  const raw = cfIp || String(req.ip || '').trim();
  if (!raw) return 'unknown';
  return raw.replace(/^::ffff:/, '').slice(0, 64);
}

function sanitizeUserIp(rawIp) {
  const cleaned = String(rawIp || '').trim().replace(/^::ffff:/, '');
  if (
    !cleaned ||
    cleaned === '0.0.0.0' ||
    cleaned === '127.0.0.1' ||
    cleaned === '::' ||
    cleaned === '::1' ||
    cleaned.includes('{') ||
    cleaned.length > 64
  ) {
    return null;
  }
  if (!/^[0-9a-fA-F.:]+$/.test(cleaned)) return null;
  return cleaned;
}

function sanitizeIsoCountry(value) {
  const code = String(value || '').trim().toUpperCase();
  if (ISO_COUNTRY_REGEX.test(code) && code !== 'XX' && code !== 'T1') {
    return code;
  }
  return '';
}

function sanitizeDeviceId(value) {
  const cleaned = String(value || '').trim();
  if (!cleaned || cleaned === 'unknown_device' || !DEVICE_ID_REGEX.test(cleaned)) {
    return '';
  }
  return cleaned;
}

function setCachedIpIntel(ip, intel, ttlMs) {
  if (ipIntelCache.size >= IP_INTEL_CACHE_MAX) {
    const oldestKey = ipIntelCache.keys().next().value;
    if (oldestKey !== undefined) ipIntelCache.delete(oldestKey);
  }
  ipIntelCache.set(ip, { intel, expiresAt: Date.now() + ttlMs });
}

// البحث عن صاحب كود الإحالة مع كاش سريع (يمنع مليون استعلام مكرر ويمنع قفل المستند أثناء التزاحم)
async function resolveReferrerByCode(inputCode) {
  const cached = referralCodeCache.get(inputCode);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.info;
  }

  const refSnap = await db
    .collection('users')
    .where('referralCode', '==', inputCode)
    .limit(1)
    .get();

  if (refSnap.empty) return null;

  const referrerDoc = refSnap.docs[0];
  const referrerData = referrerDoc.data() || {};
  let lastIp = '';
  try {
    const auditSnap = await referrerDoc.ref.collection('audit').doc('security').get();
    if (auditSnap.exists) {
      lastIp = String(auditSnap.data()?.lastIp || '');
    }
  } catch (_) {}

  const info = {
    uid: referrerDoc.id,
    isBanned: referrerData.isBanned === true,
    deviceId: sanitizeDeviceId(referrerData.deviceId),
    lastIp,
  };

  if (referralCodeCache.size >= REFERRAL_CODE_CACHE_MAX) {
    const oldestKey = referralCodeCache.keys().next().value;
    if (oldestKey !== undefined) referralCodeCache.delete(oldestKey);
  }
  referralCodeCache.set(inputCode, {
    info,
    expiresAt: Date.now() + REFERRAL_CODE_CACHE_TTL_MS,
  });

  return info;
}

// تجميع مكافآت صاحب الكود (+50 لكل إحالة) في دفعات كل 1.5 ثانية لمنع تصادم Firestore تماماً
function queueReferrerReward({ referrerUid, code, referredUid, ip }) {
  const existing = pendingReferrerCredits.get(referrerUid);
  if (existing) {
    existing.count += 1;
    existing.coins += 50;
    if (existing.sampleUids.length < 10) {
      existing.sampleUids.push(referredUid);
    }
    existing.lastIp = ip || existing.lastIp;
  } else {
    pendingReferrerCredits.set(referrerUid, {
      count: 1,
      coins: 50,
      code,
      sampleUids: [referredUid],
      lastIp: ip || 'server',
    });
  }

  if (!referrerFlushTimer) {
    referrerFlushTimer = setTimeout(() => {
      referrerFlushTimer = null;
      flushReferrerRewards().catch((err) => {
        console.error('❌ Referrer batch flush error:', err.message);
      });
    }, 1500);
  }
}

async function flushReferrerRewards() {
  if (referrerFlushTimer) {
    clearTimeout(referrerFlushTimer);
    referrerFlushTimer = null;
  }
  if (referrerFlushPromise) {
    await referrerFlushPromise;
  }
  if (pendingReferrerCredits.size === 0) return;

  const entries = Array.from(pendingReferrerCredits.entries());
  pendingReferrerCredits.clear();

  referrerFlushPromise = (async () => {
    let needsRetry = false;

    for (const [referrerUid, item] of entries) {
      try {
        const referrerRef = db.collection('users').doc(referrerUid);
        const referrerAuditRef = referrerRef.collection('audit').doc('security');
        const ledgerRef = referrerRef.collection('ledger').doc();
        const batch = db.batch();

        batch.update(referrerRef, {
          coins: admin.firestore.FieldValue.increment(item.coins),
          totalReferrals: admin.firestore.FieldValue.increment(item.count),
          lastUpdate: admin.firestore.FieldValue.serverTimestamp(),
        });

        batch.set(
          referrerAuditRef,
          {
            earnedBreakdown: {
              referral: admin.firestore.FieldValue.increment(item.coins),
            },
            totalEarned: admin.firestore.FieldValue.increment(item.coins),
            updatedAt: admin.firestore.FieldValue.serverTimestamp(),
          },
          { merge: true }
        );

        batch.set(ledgerRef, {
          type: 'referral_reward',
          amount: item.coins,
          source: 'Referral',
          ip: item.lastIp || 'server',
          createdAt: admin.firestore.FieldValue.serverTimestamp(),
          meta: {
            count: item.count,
            code: item.code,
            sampleReferredUids: item.sampleUids,
          },
        });

        await batch.commit();
      } catch (err) {
        if (err && err.code === 5) {
          console.warn(`⚠️ Skipped referral credit for deleted referrer ${referrerUid}`);
          continue;
        }
        console.error(`⚠️ Retrying referrer credit for ${referrerUid}:`, err.message);
        const cur = pendingReferrerCredits.get(referrerUid);
        if (cur) {
          cur.count += item.count;
          cur.coins += item.coins;
        } else {
          pendingReferrerCredits.set(referrerUid, item);
        }
        needsRetry = true;
      }
    }

    if (needsRetry && !referrerFlushTimer) {
      referrerFlushTimer = setTimeout(() => {
        referrerFlushTimer = null;
        flushReferrerRewards().catch(() => {});
      }, 3000);
    }
  })();

  try {
    await referrerFlushPromise;
  } finally {
    referrerFlushPromise = null;
  }

  if (pendingReferrerCredits.size > 0 && !referrerFlushTimer) {
    referrerFlushTimer = setTimeout(() => {
      referrerFlushTimer = null;
      flushReferrerRewards().catch(() => {});
    }, 1500);
  }
}

async function fetchJsonWithTimeout(url, timeoutMs = 2500) {
  if (typeof fetch !== 'function') return null;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      signal: controller.signal,
      headers: { Accept: 'application/json' },
    });
    if (!response.ok) return null;
    return await response.json();
  } catch (_) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// ==========================================
// فحص الـ VPN / Proxy / Tor / Datacenter + الدولة على السيرفر (مع كاش وFail-Open)
// ==========================================
async function inspectIpSecurity(req) {
  const proxyCountry = sanitizeIsoCountry(
    req.header('cf-ipcountry') || req.header('x-vercel-ip-country') || ''
  );
  const ip = sanitizeUserIp(getClientIp(req));

  if (!ip) {
    return {
      ip: 'unknown',
      country: proxyCountry || 'XX',
      isVpn: false,
      isProxy: false,
      isTor: false,
      isDatacenter: false,
      isSuspectedVpn: false,
      asnOrg: '',
      source: 'local',
    };
  }

  const cached = ipIntelCache.get(ip);
  if (cached && cached.expiresAt > Date.now()) {
    return {
      ...cached.intel,
      country: proxyCountry || cached.intel.country || 'XX',
    };
  }

  let intel = null;

  // 1) ProxyCheck.io (إذا أضفت PROXYCHECK_API_KEY في Render Env — دقيق جداً لكشف VPN)
  const proxyCheckKey = String(process.env.PROXYCHECK_API_KEY || '').trim();
  if (proxyCheckKey) {
    const data = await fetchJsonWithTimeout(
      `https://proxycheck.io/v2/${encodeURIComponent(ip)}?key=${encodeURIComponent(proxyCheckKey)}&vpn=1&asn=1`,
      2500
    );
    const entry = data && typeof data === 'object' ? data[ip] : null;
    if (entry && typeof entry === 'object') {
      const typeStr = String(entry.type || '').toLowerCase();
      const proxyYes = String(entry.proxy || '').toLowerCase() === 'yes';
      const isTor = typeStr.includes('tor');
      const isVpn = typeStr.includes('vpn') || (proxyYes && !typeStr.includes('hosting'));
      const isDatacenter = typeStr.includes('hosting') || typeStr.includes('datacenter');
      const isProxy = proxyYes;
      const country = proxyCountry || sanitizeIsoCountry(entry.isocode) || 'XX';
      intel = {
        ip,
        country,
        isVpn,
        isProxy,
        isTor,
        isDatacenter,
        isSuspectedVpn: Boolean(isVpn || isProxy || isTor || isDatacenter),
        asnOrg: String(entry.provider || entry.organisation || '').slice(0, 80),
        source: 'proxycheck',
      };
    }
  }

  // 2) Fallback تلقائي مجاني عبر HTTPS (ipapi.is — يعمل بدون مفتاح)
  if (!intel) {
    const data = await fetchJsonWithTimeout(
      `https://api.ipapi.is/?q=${encodeURIComponent(ip)}`,
      2500
    );
    if (data && typeof data === 'object' && !data.error) {
      const isVpn = data.is_vpn === true;
      const isProxy = data.is_proxy === true;
      const isTor = data.is_tor === true;
      const isDatacenter = data.is_datacenter === true;
      const country = proxyCountry || sanitizeIsoCountry(data.location?.country_code) || 'XX';
      intel = {
        ip,
        country,
        isVpn,
        isProxy,
        isTor,
        isDatacenter,
        isSuspectedVpn: Boolean(isVpn || isProxy || isTor || isDatacenter),
        asnOrg: String(data.asn?.org || data.company?.name || '').slice(0, 80),
        source: 'ipapi.is',
      };
    }
  }

  // 3) Fallback أخير للدولة فقط (api.country.is) — Fail-Open بدون تعطيل المستخدم البريء
  if (!intel) {
    let fallbackCountry = proxyCountry || 'XX';
    if (fallbackCountry === 'XX') {
      const cData = await fetchJsonWithTimeout(
        `https://api.country.is/${encodeURIComponent(ip)}`,
        2000
      );
      fallbackCountry = sanitizeIsoCountry(cData?.country) || 'XX';
    }
    intel = {
      ip,
      country: fallbackCountry,
      isVpn: false,
      isProxy: false,
      isTor: false,
      isDatacenter: false,
      isSuspectedVpn: false,
      asnOrg: '',
      source: 'fallback',
    };
    setCachedIpIntel(ip, intel, IP_INTEL_NEG_TTL_MS);
    return intel;
  }

  setCachedIpIntel(ip, intel, IP_INTEL_TTL_MS);
  return intel;
}

// تنظيف وتحليل بصمة الأمان القادمة من تطبيق Flutter (securitySignals + deviceId)
function parseClientSecurityPayload(body, ipIntel) {
  const safeBody = body && typeof body === 'object' ? body : {};
  const clientDeviceId = sanitizeDeviceId(safeBody.deviceId);
  const raw =
    safeBody.securitySignals &&
    typeof safeBody.securitySignals === 'object' &&
    !Array.isArray(safeBody.securitySignals)
      ? safeBody.securitySignals
      : {};

  const clientVpn = Boolean(
    raw.vpnActive === true ||
    raw.isVpn === true ||
    raw.hasVpn === true ||
    raw.hasVpnInterface === true ||
    raw.vpnDetected === true ||
    raw.proxyEnabled === true ||
    raw.isProxy === true ||
    raw.hasProxy === true
  );

  const isRooted = Boolean(
    raw.isRooted === true ||
    raw.isJailbroken === true ||
    raw.rooted === true ||
    raw.rootDetected === true
  );

  const isEmulator = Boolean(
    raw.isEmulator === true ||
    raw.emulator === true ||
    raw.isPhysicalDevice === false
  );

  const detectedIpCountry = sanitizeIsoCountry(
    raw.detectedIpCountry || raw.ipCountry || ''
  );
  const simCountry = sanitizeIsoCountry(
    raw.simCountry || raw.simCountryIso || raw.carrierCountry || ''
  );
  const localeCountry = sanitizeIsoCountry(
    raw.localeCountry || raw.deviceCountry || ''
  );
  const timezone = String(raw.timezone || raw.timeZone || raw.timeZoneName || '')
    .replace(CONTROL_CHARS_REGEX, '')
    .trim()
    .slice(0, 64);

  const serverCountry = ipIntel?.country && ipIntel.country !== 'XX' ? ipIntel.country : '';

  // كشف التعارض بين دولة الـ IP وإشارات الجهاز (الشريحة/المنطقة الزمنية/الدولة المكتشفة)
  const ipCountryConflict = Boolean(
    detectedIpCountry && serverCountry && detectedIpCountry !== serverCountry
  );
  const simCountryConflict = Boolean(
    simCountry && serverCountry && simCountry !== serverCountry
  );
  const timezoneMismatch = Boolean(
    raw.timezoneMismatch === true ||
    raw.countryMismatch === true ||
    ipCountryConflict ||
    simCountryConflict
  );

  const flags = [];
  if (ipIntel?.isVpn || ipIntel?.isProxy || ipIntel?.isTor) {
    flags.push('VPN_OR_PROXY_IP');
  }
  if (ipIntel?.isDatacenter) {
    flags.push('DATACENTER_IP');
  }
  if (clientVpn) {
    flags.push('CLIENT_VPN_SIGNAL');
  }
  if (isRooted || isEmulator) {
    flags.push('ROOT_OR_EMULATOR');
  }
  if (timezoneMismatch) {
    flags.push('TIMEZONE_COUNTRY_MISMATCH');
  }

  const shouldBlockVpn = Boolean(
    ipIntel?.isVpn ||
    ipIntel?.isProxy ||
    ipIntel?.isTor ||
    clientVpn ||
    (process.env.BLOCK_DATACENTER_IP === 'true' && ipIntel?.isDatacenter)
  );

  return {
    clientDeviceId,
    clientVpn,
    isRooted,
    isEmulator,
    detectedIpCountry,
    simCountry,
    localeCountry,
    timezone,
    timezoneMismatch,
    flags,
    shouldBlockVpn,
    snapshot: {
      clientVpn,
      isRooted,
      isEmulator,
      detectedIpCountry,
      simCountry,
      localeCountry,
      timezone,
      timezoneMismatch,
      serverIpVpn: Boolean(ipIntel?.isVpn),
      serverIpProxy: Boolean(ipIntel?.isProxy),
      serverIpTor: Boolean(ipIntel?.isTor),
      serverIpDatacenter: Boolean(ipIntel?.isDatacenter),
      asnOrg: ipIntel?.asnOrg || '',
      intelSource: ipIntel?.source || 'local',
    },
  };
}

function isVpnHardBlocked(uid, security) {
  if (process.env.ENFORCE_VPN_BLOCK !== 'true') return false;
  if (uid && VPN_EXEMPT_UIDS.has(uid)) return false;
  return Boolean(security && security.shouldBlockVpn);
}

function isValidUid(uid) {
  return typeof uid === 'string' && /^[a-zA-Z0-9_-]{6,128}$/.test(uid);
}

function isValidEmail(email) {
  return /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email);
}

function sanitizeDocId(value, maxLen = 120) {
  return String(value).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, maxLen);
}

function sha256(value) {
  return crypto.createHash('sha256').update(String(value).trim().toLowerCase()).digest('hex');
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function getTodayUtcKey() {
  const now = new Date();
  const y = now.getUTCFullYear();
  const m = String(now.getUTCMonth() + 1).padStart(2, '0');
  const d = String(now.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function getSecondsUntilUtcMidnight() {
  const now = new Date();
  const nextMidnight = Date.UTC(
    now.getUTCFullYear(),
    now.getUTCMonth(),
    now.getUTCDate() + 1,
    0, 0, 0
  );
  return Math.max(60, Math.ceil((nextMidnight - now.getTime()) / 1000));
}

function pickWeightedIndex(weights) {
  const total = weights.reduce((a, b) => a + b, 0);
  const r = crypto.randomInt(0, total);
  let cumulative = 0;
  for (let i = 0; i < weights.length; i++) {
    cumulative += weights[i];
    if (r < cumulative) return i;
  }
  return 0;
}

// ==========================================
// دوال التدقيق المالي ومراقبة الـ IP والـ VPN والدولة والـ Chargeback
// ==========================================
function buildAuditUpdate(
  auditData,
  {
    sourceKey,
    earnedCoins = 0,
    redeemedCoins = 0,
    chargebackCoins = 0,
    unrecoveredDebt = 0,
    ip = null,
    country = null,
    extraFlags = [],
    securitySnapshot = null,
  }
) {
  const data = auditData || {};
  const prevIp = typeof data.lastIp === 'string' ? data.lastIp : '';
  const recentIps = Array.isArray(data.recentIps) ? data.recentIps.slice(0, 20) : [];
  let ipChangeCount = Number(data.ipChangeCount || 0);
  const prevCountry = typeof data.lastCountry === 'string' ? data.lastCountry : '';
  const recentCountries = Array.isArray(data.recentCountries) ? data.recentCountries.slice(0, 10) : [];
  const flags = new Set(Array.isArray(data.flags) ? data.flags : []);

  if (Array.isArray(extraFlags)) {
    for (const f of extraFlags) {
      if (typeof f === 'string' && f.trim()) flags.add(f.trim());
    }
  }

  const update = {
    updatedAt: admin.firestore.FieldValue.serverTimestamp(),
  };

  if (ip && ip !== 'unknown') {
    if (!recentIps.includes(ip)) {
      recentIps.unshift(ip);
      if (recentIps.length > 20) recentIps.pop();
    }
    if (prevIp && prevIp !== ip) {
      ipChangeCount += 1;
      update.lastIpChangeAt = admin.firestore.FieldValue.serverTimestamp();
      if (data.lastActionAt && typeof data.lastActionAt.toMillis === 'function') {
        const diffMs = Date.now() - data.lastActionAt.toMillis();
        if (diffMs < 5 * 60 * 1000) {
          flags.add('RAPID_IP_SWITCH');
        }
      }
    }
    if (recentIps.length >= 6) {
      flags.add('HIGH_IP_CHURN');
    }
    update.lastIp = ip;
    update.recentIps = recentIps;
    update.uniqueIpCount = recentIps.length;
    update.ipChangeCount = ipChangeCount;
    update.lastActionAt = admin.firestore.FieldValue.serverTimestamp();
  }

  const cleanCountry = sanitizeIsoCountry(country);
  if (cleanCountry) {
    if (!recentCountries.includes(cleanCountry)) {
      recentCountries.unshift(cleanCountry);
      if (recentCountries.length > 10) recentCountries.pop();
    }
    if (prevCountry && prevCountry !== cleanCountry) {
      if (data.lastActionAt && typeof data.lastActionAt.toMillis === 'function') {
        const diffMs = Date.now() - data.lastActionAt.toMillis();
        if (diffMs < 6 * 60 * 60 * 1000) {
          flags.add('RAPID_COUNTRY_SWITCH');
        }
      }
    }
    update.lastCountry = cleanCountry;
    update.recentCountries = recentCountries;
  }

  if (securitySnapshot && typeof securitySnapshot === 'object') {
    update.lastSecuritySignals = securitySnapshot;
  }

  const prevBreakdown = (data.earnedBreakdown && typeof data.earnedBreakdown === 'object')
    ? { ...data.earnedBreakdown }
    : {};
  let totalEarned = Number(data.totalEarned || 0);
  let totalRedeemed = Number(data.totalRedeemed || 0);
  let chargebackCount = Number(data.chargebackCount || 0);
  let totalChargebackCoins = Number(data.chargebackCoins || 0);
  let unrecoveredChargebackDebt = Number(data.unrecoveredChargebackDebt || 0);

  if (sourceKey && earnedCoins > 0) {
    prevBreakdown[sourceKey] = Number(prevBreakdown[sourceKey] || 0) + earnedCoins;
    totalEarned += earnedCoins;
    update.earnedBreakdown = prevBreakdown;
    update.totalEarned = totalEarned;
  }

  if (redeemedCoins > 0) {
    totalRedeemed += redeemedCoins;
    update.totalRedeemed = totalRedeemed;
  }

  if (chargebackCoins > 0) {
    chargebackCount += 1;
    totalChargebackCoins += chargebackCoins;
    unrecoveredChargebackDebt += Math.max(0, unrecoveredDebt);
    flags.add('HAS_CHARGEBACK');
    update.chargebackCount = chargebackCount;
    update.chargebackCoins = totalChargebackCoins;
    update.unrecoveredChargebackDebt = unrecoveredChargebackDebt;
    update.lastChargebackAt = admin.firestore.FieldValue.serverTimestamp();
  }

  update.flags = Array.from(flags);

  return {
    update,
    flags: update.flags,
    earnedBreakdown: prevBreakdown,
    totalEarned,
    totalRedeemed,
    chargebackCount,
    chargebackCoins: totalChargebackCoins,
    unrecoveredChargebackDebt,
    uniqueIpCount: recentIps.length,
    ipChangeCount,
    lastIp: update.lastIp || prevIp || 'unknown',
    lastCountry: update.lastCountry || prevCountry || 'XX',
    recentCountries,
  };
}

function writeLedgerEntry(t, userRef, { type, amount, source, ip = 'server', meta = null }) {
  const ledgerRef = userRef.collection('ledger').doc();
  const payload = {
    type,
    amount,
    source,
    ip,
    createdAt: admin.firestore.FieldValue.serverTimestamp(),
  };
  if (meta && typeof meta === 'object') {
    payload.meta = meta;
  }
  t.set(ledgerRef, payload);
}

async function deleteCollectionInChunks(collectionRef, chunkSize = 400) {
  while (true) {
    const snap = await collectionRef.limit(chunkSize).get();
    if (snap.empty) break;
    const batch = db.batch();
    snap.docs.forEach((doc) => batch.delete(doc.ref));
    await batch.commit();
    if (snap.size < chunkSize) break;
  }
}

// التحقق الصارم من توكن Firebase Auth (يرفض التوكنات الملغاة أو المحذوفة فوراً)
async function verifyFirebaseToken(req, res, next) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, error: 'MISSING_TOKEN' });
  }
  const idToken = authHeader.slice(7).trim();
  if (!idToken) {
    return res.status(401).json({ success: false, error: 'MISSING_TOKEN' });
  }
  try {
    const decoded = await admin.auth().verifyIdToken(idToken, true);
    req.uid = decoded.uid;
    req.userEmail = (decoded.email || '').trim().toLowerCase();
    return next();
  } catch (err) {
    return res.status(401).json({ success: false, error: 'INVALID_TOKEN' });
  }
}

// التحقق من Firebase App Check (يُفعّل من Render عبر ENFORCE_APP_CHECK=true بعد الإنتاج)
async function verifyAppCheck(req, res, next) {
  if (process.env.ENFORCE_APP_CHECK !== 'true') return next();
  const appCheckToken = req.header('X-Firebase-AppCheck');
  if (!appCheckToken) {
    return res.status(401).json({ success: false, error: 'MISSING_APP_CHECK' });
  }
  try {
    await admin.appCheck().verifyToken(appCheckToken);
    return next();
  } catch (err) {
    return res.status(401).json({ success: false, error: 'INVALID_APP_CHECK' });
  }
}

app.get('/', (req, res) => {
  res.status(200).send('PlayFun Secure Server is Running!');
});

// مسار خفيف جداً لـ cron-job.org (بدون أي قراءة من Firestore)
app.get('/health', (req, res) => {
  res.status(200).send('OK');
});

// فحص الشبكة والـ VPN والدولة عبر السيرفر (للاستخدام الاختياري من التطبيق بدون كشف مفاتيح)
app.get('/api/check-network', preAuthIpLimiter, async (req, res) => {
  try {
    const ipIntel = await inspectIpSecurity(req);
    return res.status(200).json({
      success: true,
      country: ipIntel.country,
      isVpn: ipIntel.isVpn,
      isProxy: ipIntel.isProxy,
      isTor: ipIntel.isTor,
      isDatacenter: ipIntel.isDatacenter,
      isSuspectedVpn: ipIntel.isSuspectedVpn,
    });
  } catch (err) {
    console.error('❌ /api/check-network Error:', err);
    return res.status(200).json({
      success: true,
      country: 'XX',
      isVpn: false,
      isProxy: false,
      isTor: false,
      isDatacenter: false,
      isSuspectedVpn: false,
    });
  }
});

// ==========================================
// 0. صفحات سياسة الخصوصية وحذف الحساب (Google Play)
// ==========================================
const SUPPORT_EMAIL = escapeHtml(
  (process.env.SUPPORT_EMAIL || 'support0gamerewards.top@gmail.com').trim()
);
const APP_NAME = 'PlayFun';
const PACKAGE_ID = 'top.gamesrewards.app';

const LEGAL_PAGE_STYLE = `
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; background: #f8f9fb; color: #1f2937; margin: 0; padding: 24px 16px; line-height: 1.7; }
  .card { max-width: 820px; margin: 0 auto; background: #ffffff; border-radius: 14px; padding: 32px; box-shadow: 0 4px 20px rgba(0,0,0,0.06); }
  h1 { margin-top: 0; color: #111827; font-size: 26px; border-bottom: 2px solid #d4af37; padding-bottom: 12px; }
  h2 { color: #111827; font-size: 19px; margin-top: 28px; }
  p, li { color: #374151; font-size: 15px; }
  ul, ol { padding-left: 22px; }
  a { color: #b45309; text-decoration: none; font-weight: 600; }
  a:hover { text-decoration: underline; }
  .meta { color: #6b7280; font-size: 14px; margin-bottom: 20px; }
  .box { background: #fffbeb; border-left: 4px solid #d4af37; padding: 14px 18px; border-radius: 6px; margin: 18px 0; }
`;

app.get('/privacy-policy', (req, res) => {
  res.status(200).type('html').send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Privacy Policy - ${APP_NAME}</title>
  <style>${LEGAL_PAGE_STYLE}</style>
</head>
<body>
  <div class="card">
    <h1>Privacy Policy — ${APP_NAME}</h1>
    <p class="meta">Last updated: December 2026 | Package ID: ${PACKAGE_ID}</p>

    <p>This Privacy Policy explains how <strong>${APP_NAME}</strong> ("we", "our", or "the App") collects, uses, and protects your information when you use our mobile application.</p>

    <h2>1. Information We Collect</h2>
    <ul>
      <li><strong>Account Information:</strong> Email address, username, and unique user ID (UID) created through Firebase Authentication / Google Sign-In.</li>
      <li><strong>Device, IP Address, Approximate Location &amp; Anti-Fraud Information:</strong> App-scoped Device ID, IP address and approximate IP-based region/location, basic security signals (such as VPN, proxy, or root/jailbreak detection), and Google Play Integrity / App Check verification tokens strictly to prevent fraud and multi-account abuse.</li>
      <li><strong>Activity &amp; Rewards Data:</strong> Virtual coin balance, non-monetary in-app VIP gems and VIP status, transaction history, daily check-ins, completed offerwall transactions, referral codes, and leaderboard ranking.</li>
      <li><strong>Redemption &amp; Support Details:</strong> Digital reward codes are delivered directly inside your in-app Inventory; for PayPal rewards, we collect the PayPal email you voluntarily submit, as well as details provided in in-app support tickets.</li>
      <li><strong>Advertising &amp; Diagnostics Data:</strong> Advertising ID (AAID), crash logs, and ad interaction diagnostics collected by our advertising and offerwall partners.</li>
    </ul>

    <h2>2. How We Use Your Information</h2>
    <ul>
      <li>To create and maintain your account and sync your virtual coin balance and in-app VIP status.</li>
      <li>To credit virtual coins from daily activities, referrals, and partner offerwalls, and non-monetary VIP gems from optional rewarded videos for in-app cosmetic/ad-free perks.</li>
      <li>To process digital reward redemption requests and respond to customer support inquiries.</li>
      <li>To detect, prevent, and block fraudulent activity, VPN/proxy abuse, automated bots, and policy violations.</li>
    </ul>

    <h2>3. Third-Party Services</h2>
    <p>The App integrates trusted third-party services that may collect information in accordance with their own privacy policies:</p>
    <ul>
      <li><strong>Google Firebase</strong> (Authentication, Cloud Firestore, App Check): <a href="https://firebase.google.com/support/privacy" target="_blank" rel="noopener">Firebase Privacy Policy</a></li>
      <li><strong>Google AdMob</strong> (Rewarded &amp; Banner Advertising): <a href="https://policies.google.com/privacy" target="_blank" rel="noopener">Google Privacy Policy</a></li>
      <li><strong>Partner Offerwalls (UPWALL, Mooffers &amp; Torox):</strong> Receive your anonymized App User ID to track completed offers and surveys and credit your virtual coin balance via secure server-to-server postbacks.</li>
    </ul>

    <h2>4. Data Security &amp; Retention</h2>
    <p>All communication between the App and our servers is encrypted via HTTPS/TLS. We retain your account data for as long as your account remains active. Certain irreversible hashed anti-fraud records (such as one-way SHA-256 hashes for referral abuse prevention) and completed transaction logs may be retained as needed to protect platform integrity.</p>

    <h2>5. Account &amp; Data Deletion</h2>
    <p>You may permanently delete your account and associated personal data at any time directly inside the App (Settings &rarr; Delete Account) or by following the instructions on our <a href="/delete-account">Account Deletion Page</a>.</p>

    <h2>6. Age Requirement &amp; Children's Privacy</h2>
    <p>${APP_NAME} is intended for users aged <strong>18 and older</strong> and is not directed to children under the age of 13 (or the applicable minimum age in your jurisdiction). We do not knowingly collect personal information from children. If you believe a child has provided us with personal data, please contact us immediately so we can delete it.</p>

    <h2>7. Disclaimer</h2>
    <p>${APP_NAME} is an independent loyalty rewards application and is not affiliated with, sponsored by, or endorsed by Google LLC, Apple Inc., Amazon, Visa Inc., PayPal, or the publishers of PUBG Mobile or Free Fire. All trademarks belong to their respective owners.</p>

    <h2>8. Changes to This Policy</h2>
    <p>We may update this Privacy Policy from time to time. Any changes will be posted on this page with an updated revision date.</p>

    <h2>9. Contact Us</h2>
    <p>If you have any questions about this Privacy Policy, please contact us at: <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a></p>
  </div>
</body>
</html>`);
});

app.get('/delete-account', (req, res) => {
  res.status(200).type('html').send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Delete Account - ${APP_NAME}</title>
  <style>${LEGAL_PAGE_STYLE}</style>
</head>
<body>
  <div class="card">
    <h1>Account &amp; Data Deletion — ${APP_NAME}</h1>
    <p class="meta">App: ${APP_NAME} (${PACKAGE_ID})</p>

    <p>Users of <strong>${APP_NAME}</strong> can request permanent deletion of their account and associated personal data at any time using either method below:</p>

    <h2>Option 1: Delete Directly Inside the App (Instant)</h2>
    <ol>
      <li>Open the <strong>${APP_NAME}</strong> app and sign in to your account.</li>
      <li>Go to the <strong>Settings</strong> tab.</li>
      <li>Tap <strong>Delete Account</strong> and confirm the deletion request.</li>
    </ol>

    <h2>Option 2: Request Deletion via Email</h2>
    <div class="box">
      If you cannot access the app, send an email from your registered email address to <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a> with the subject line <strong>"Account Deletion Request - ${APP_NAME}"</strong>. We will verify ownership and process your deletion within <strong>7 business days</strong>.
    </div>

    <h2>What Data Is Deleted</h2>
    <ul>
      <li>Your Firebase Authentication account (email and login credentials).</li>
      <li>Your user profile, username, virtual coin balance, VIP gems/status, notifications, coin ledger, and activity history.</li>
      <li>In-app support tickets and messages associated with your account.</li>
    </ul>

    <h2>What Data May Be Retained</h2>
    <ul>
      <li>Irreversible anonymized SHA-256 hashes used strictly to prevent referral and bonus abuse.</li>
      <li>Completed reward redemption transaction logs required for accounting and anti-fraud auditing (retained for up to 180 days, then purged).</li>
    </ul>

    <p>For assistance or questions, contact <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a> or view our <a href="/privacy-policy">Privacy Policy</a>.</p>
  </div>
</body>
</html>`);
});

// ==========================================
// 1. مسارات الـ Postback (UPWALL, AdMantum, Mooffers) مع دعم Chargeback / Reversal
// ==========================================
function isReversalPostback(req, numericAmount) {
  if (numericAmount < 0) return true;

  const payoutRaw = getNonMacroParam(req, 'payout', 'usd_payout');
  if (payoutRaw !== '') {
    const payoutNum = Number(payoutRaw);
    if (Number.isFinite(payoutNum) && payoutNum < 0) return true;
  }

  const reversalValues = new Set([
    '0', '2', '-1',
    'reversed', 'reversal', 'chargeback',
    'rejected', 'cancelled', 'canceled', 'declined', 'fraud', 'deduct',
  ]);

  const statusVal = getNonMacroParam(req, 'status', 'event_status').toLowerCase();
  const typeVal = getNonMacroParam(req, 'type', 'action', 'event_type').toLowerCase();
  const cbFlag = getNonMacroParam(req, 'chargeback', 'is_reversal').toLowerCase();

  if (statusVal && reversalValues.has(statusVal)) return true;
  if (typeVal && reversalValues.has(typeVal)) return true;
  if (cbFlag === '1' || cbFlag === 'true') return true;
  return false;
}

async function flagPendingRedemptionsOnChargeback(uid, network, coinsDeducted, txId) {
  try {
    const reqSnap = await db
      .collection('redemption_requests')
      .where('userId', '==', uid)
      .where('status', '==', 'pending')
      .limit(50)
      .get();

    if (reqSnap.empty) return;

    const batch = db.batch();
    reqSnap.docs.forEach((doc) => {
      batch.set(doc.ref, {
        riskLevel: 'HIGH',
      }, { merge: true });

      const auditRef = db.collection('redemption_audits').doc(doc.id);
      batch.set(auditRef, {
        riskLevel: 'HIGH',
        riskFlags: admin.firestore.FieldValue.arrayUnion(
          'HAS_CHARGEBACK',
          'POST_REDEEM_CHARGEBACK'
        ),
        postRedeemChargebackCoins: admin.firestore.FieldValue.increment(coinsDeducted),
        lastChargebackNetwork: network,
        lastChargebackTxId: txId,
        lastChargebackAt: admin.firestore.FieldValue.serverTimestamp(),
      }, { merge: true });
    });

    await batch.commit();
    console.warn(`🚨 Flagged ${reqSnap.size} pending redemption(s) for user ${uid} after ${network} chargeback.`);
  } catch (err) {
    console.error('⚠️ Failed to flag pending redemptions after chargeback:', err.message);
  }
}

async function processOfferPostback({
  uid,
  amount,
  network,
  offerId,
  isReversal = false,
  postbackIp = 'postback',
  userOfferIp = null,
}) {
  const cleanUid = String(uid || '').trim();
  const numericAmount = Number(amount);
  const reversal = isReversal === true || numericAmount < 0;
  const coinsAbs = Math.floor(Math.abs(numericAmount));
  const cleanOfferId = String(offerId || '').trim();
  const validUserIp = sanitizeUserIp(userOfferIp);

  if (!isValidUid(cleanUid) || !Number.isFinite(numericAmount) || coinsAbs <= 0 || coinsAbs > MAX_SINGLE_REWARD) {
    const err = new Error('Invalid userId or reward amount');
    err.statusCode = 400;
    throw err;
  }

  if (!cleanOfferId || cleanOfferId.length > 200) {
    const err = new Error('Invalid transaction/offer ID');
    err.statusCode = 400;
    throw err;
  }

  const safeUid = sanitizeDocId(cleanUid, 128);
  const safeOfferId = sanitizeDocId(cleanOfferId, 120);
  const txId = reversal
    ? `REV_${network}_${safeOfferId}_${safeUid}`
    : `${network}_${safeOfferId}_${safeUid}`;

  const txRef = db.collection('completed_offers').doc(txId);
  const userRef = db.collection('users').doc(cleanUid);
  const challengeRef = userRef.collection('activity').doc('challenges');
  const auditRef = userRef.collection('audit').doc('security');

  let processedReversal = false;
  let ignoredReason = null;

  await db.runTransaction(async (t) => {
    const txDoc = await t.get(txRef);
    if (txDoc.exists) {
      ignoredReason = 'DUPLICATE';
      console.log(`⚠️ Duplicate ${reversal ? 'reversal' : 'postback'} ignored: ${txId}`);
      return;
    }

    const userDoc = await t.get(userRef);
    if (!userDoc.exists) {
      ignoredReason = 'USER_NOT_FOUND';
      console.warn(`⚠️ ${reversal ? 'Reversal' : 'Postback'} ignored for missing/deleted user ${cleanUid}: ${txId}`);
      return;
    }

    const userData = userDoc.data() || {};
    if (!reversal && userData.isBanned === true) {
      ignoredReason = 'USER_BANNED';
      console.warn(`🚫 Postback credit skipped for banned user ${cleanUid}: ${txId}`);
      return;
    }

    const auditDoc = await t.get(auditRef);
    const challengeDoc = (reversal && coinsAbs >= MIN_OFFER_COINS_FOR_CHALLENGE)
      ? await t.get(challengeRef)
      : null;

    const currentCoins = Number(userData.coins || 0);
    const currentNotifications = Array.isArray(userData.notifications)
      ? userData.notifications
      : [];

    if (reversal) {
      const actualDeducted = Math.min(Math.max(0, currentCoins), coinsAbs);
      const unrecoveredDebt = coinsAbs - actualDeducted;
      const newBalance = Math.max(0, currentCoins - coinsAbs);

      const auditResult = buildAuditUpdate(
        auditDoc.exists ? auditDoc.data() : {},
        {
          sourceKey: null,
          chargebackCoins: coinsAbs,
          unrecoveredDebt,
          ip: validUserIp,
        }
      );

      t.update(userRef, {
        coins: newBalance,
        lastUpdate: admin.firestore.FieldValue.serverTimestamp(),
        notifications: [
          {
            title: '⚠️ تعديل رصيد (استرجاع عرض)',
            body: `تم خصم ${coinsAbs} عملة بسبب إلغاء عرض من قِبل المعلِن (${network}).`,
            time: 'الآن',
          },
          ...currentNotifications.slice(0, 19),
        ],
      });

      t.set(txRef, {
        type: 'chargeback',
        uid: cleanUid,
        network,
        coins: -coinsAbs,
        actualDeducted,
        unrecoveredDebt,
        offerId: cleanOfferId,
        postbackIp,
        userOfferIp: validUserIp || 'unknown',
        createdAt: admin.firestore.FieldValue.serverTimestamp(),
      });

      if (challengeDoc && challengeDoc.exists) {
        const prevCount = Number(challengeDoc.data()?.monlix_count || 0);
        if (prevCount > 0) {
          t.set(challengeRef, {
            monlix_count: prevCount - 1,
            updatedAt: admin.firestore.FieldValue.serverTimestamp(),
          }, { merge: true });
        }
      }

      t.set(auditRef, auditResult.update, { merge: true });
      writeLedgerEntry(t, userRef, {
        type: 'chargeback',
        amount: -coinsAbs,
        source: network,
        ip: validUserIp || postbackIp,
        meta: { offerId: cleanOfferId, txId, actualDeducted, unrecoveredDebt },
      });

      processedReversal = true;
      return;
    }

    const auditResult = buildAuditUpdate(
      auditDoc.exists ? auditDoc.data() : {},
      { sourceKey: 'offer', earnedCoins: coinsAbs, ip: validUserIp }
    );

    t.update(userRef, {
      coins: currentCoins + coinsAbs,
      lastUpdate: admin.firestore.FieldValue.serverTimestamp(),
      notifications: [
        {
          title: '🎉 مكافأة عرض جديدة!',
          body: `تمت إضافة ${coinsAbs} عملة افتراضية من جدار عروض ${network}`,
          time: 'الآن',
        },
        ...currentNotifications.slice(0, 19),
      ],
    });

    t.set(txRef, {
      type: 'credit',
      uid: cleanUid,
      network,
      coins: coinsAbs,
      offerId: cleanOfferId,
      postbackIp,
      userOfferIp: validUserIp || 'unknown',
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
    });

    if (coinsAbs >= MIN_OFFER_COINS_FOR_CHALLENGE) {
      t.set(challengeRef, {
        monlix_count: admin.firestore.FieldValue.increment(1),
        updatedAt: admin.firestore.FieldValue.serverTimestamp(),
      }, { merge: true });
    }

    t.set(auditRef, auditResult.update, { merge: true });
    writeLedgerEntry(t, userRef, {
      type: 'offer',
      amount: coinsAbs,
      source: network,
      ip: validUserIp || postbackIp,
      meta: { offerId: cleanOfferId, txId },
    });
  });

  if (processedReversal) {
    await flagPendingRedemptionsOnChargeback(cleanUid, network, coinsAbs, txId);
  }

  return { reversal, coins: coinsAbs, ignoredReason };
}

async function handleUpwallPostback(req, res) {
  try {
    const expectedPassword = (process.env.UPWALL_POSTBACK_PASSWORD || '').trim();
    const providedPassword = getParam(req, 'password', 'secret');

    if (!isValidSecret(providedPassword, expectedPassword)) {
      console.warn(`🚫 Unauthorized UPWALL postback attempt from IP: ${req.ip}`);
      return res.status(403).send('Forbidden');
    }

    const subId = getNonMacroParam(req, 'subId', 'userid', 'uid');
    const reward = getNonMacroParam(req, 'reward', 'user_amount', 'amount');
    const offerId = getNonMacroParam(req, 'transId', 'transactionID', 'transaction_id', 'tx_id', 'offerId', 'offer_id');
    const userOfferIp = getNonMacroParam(req, 'ip', 'ip_address', 'user_ip', 'userIp');

    if (!subId || !reward || !offerId) {
      return res.status(400).send('Missing required parameters');
    }

    const reversal = isReversalPostback(req, Number(reward));
    const result = await processOfferPostback({
      uid: subId,
      amount: reward,
      network: 'UPWALL',
      offerId,
      isReversal: reversal,
      postbackIp: getClientIp(req),
      userOfferIp,
    });

    if (!result.ignoredReason) {
      console.log(
        result.reversal
          ? `⚠️ UPWALL CHARGEBACK: User ${subId} deducted ${result.coins} coins.`
          : `✅ UPWALL: User ${subId} credited with ${result.coins} coins.`
      );
    }
    return res.status(200).send('1');
  } catch (error) {
    console.error('❌ UPWALL Postback Error:', error.message);
    const code = error.statusCode || 500;
    return res.status(code).send('0');
  }
}

async function handleAdmantumPostback(req, res) {
  try {
    const expectedSecret = (process.env.ADMANTUM_POSTBACK_SECRET || '').trim();
    const providedSecret = getParam(req, 'secret', 'password');

    if (!isValidSecret(providedSecret, expectedSecret)) {
      console.warn(`🚫 Unauthorized AdMantum postback attempt from IP: ${req.ip}`);
      return res.status(403).send('Forbidden');
    }

    const uid = getNonMacroParam(req, 'uid', 'user_id', 'subId', 'subid');
    const amount = getNonMacroParam(req, 'amount', 'virtual_currency', 'reward');
    const offerId = getNonMacroParam(req, 'transaction_id', 'tx_id', 'offer_id', 'of_id');
    const userOfferIp = getNonMacroParam(req, 'ip', 'ip_address', 'user_ip');

    if (!uid || !amount || !offerId) {
      return res.status(400).send('Missing required parameters');
    }

    const reversal = isReversalPostback(req, Number(amount));
    const result = await processOfferPostback({
      uid,
      amount,
      network: 'AdMantum',
      offerId,
      isReversal: reversal,
      postbackIp: getClientIp(req),
      userOfferIp,
    });

    if (!result.ignoredReason) {
      console.log(
        result.reversal
          ? `⚠️ AdMantum CHARGEBACK: User ${uid} deducted ${result.coins} coins.`
          : `✅ AdMantum: User ${uid} credited with ${result.coins} coins.`
      );
    }
    return res.status(200).send('OK');
  } catch (error) {
    console.error('❌ AdMantum Postback Error:', error.message);
    const code = error.statusCode || 500;
    return res.status(code).send('ERROR');
  }
}

// ==========================================
// Mooffers S2S Postback (Offers + Surveys | POST JSON & GET | HMAC-SHA256)
// ==========================================
async function handleMooffersPostback(req, res) {
  try {
    const primarySecret = (
      process.env.MOOFFERS_POSTBACK_SECRET ||
      process.env.MOOFFERS_SECRET ||
      ''
    ).trim();
    const oldSecret = (process.env.MOOFFERS_POSTBACK_SECRET_OLD || '').trim();
    const validSecrets = [primarySecret, oldSecret].filter(Boolean);

    if (validSecrets.length === 0) {
      console.error('❌ MOOFFERS_POSTBACK_SECRET is not configured in Render Environment!');
      return res.status(500).json({ success: false, error: 'SERVER_NOT_CONFIGURED' });
    }

    if (!verifyMooffersSignature(req, validSecrets)) {
      console.warn(`🚫 Unauthorized Mooffers postback signature from IP: ${req.ip}`);
      return res.status(403).json({ success: false, error: 'INVALID_SIGNATURE' });
    }

    const expectedAppId = (process.env.MOOFFERS_APP_ID || 'app_4adb8b4733805def').trim();
    const providedAppId = getNonMacroParam(req, 'app_id');
    if (providedAppId && expectedAppId && providedAppId !== expectedAppId) {
      console.warn(`🚫 Mooffers app_id mismatch: ${providedAppId}`);
      return res.status(403).json({ success: false, error: 'INVALID_APP_ID' });
    }

    const uid = getNonMacroParam(req, 'uid', 'user_id', 'subId');
    const eventType = getNonMacroParam(req, 'event_type', 'type').toLowerCase();
    const statusVal = getNonMacroParam(req, 'status', 'event_status').toLowerCase();
    const refId = getNonMacroParam(req, 'ref_id');
    const isTest =
      getNonMacroParam(req, 'is_test').toLowerCase() === 'true' ||
      getNonMacroParam(req, 'traffic_mode').toLowerCase() === 'test';

    // منع إضافة عملات حقيقية عند إرسال Postback تجريبي من لوحة Mooffers
    if (isTest && process.env.ALLOW_MOOFFERS_TEST_CREDITS !== 'true') {
      console.log(`🧪 [TEST] Mooffers test postback verified and ignored for user ${uid || 'unknown'}`);
      return res.status(200).json({ success: true, ignored: 'TEST_MODE' });
    }

    const conversionId =
      getNonMacroParam(
        req,
        'conversion_id',
        'conversion_no',
        'network_tx_id',
        'reward_log_id',
        'callback_id',
        'callback_no',
        'transaction_id',
        'tx_id',
        'order_id'
      ) ||
      String(req.header('Idempotency-Key') || req.header('X-Callback-Id') || '').trim();

    const rewardRaw = getNonMacroParam(
      req,
      'reward',
      'reward_virtual',
      'amount',
      'coins',
      'virtual_currency'
    );
    const userOfferIp = getNonMacroParam(req, 'ip', 'ip_address', 'user_ip');

    if (!uid || !conversionId) {
      return res.status(400).json({ success: false, error: 'MISSING_REQUIRED_PARAMETERS' });
    }

    const numericReward = rewardRaw !== '' ? Number(rewardRaw) : 0;
    const reversal =
      eventType === 'reversal' ||
      statusVal === 'reversed' ||
      isReversalPostback(req, numericReward);

    if (!reversal && ['pending', 'hold', 'processing'].includes(statusVal)) {
      return res.status(200).json({ success: true, ignored: 'PENDING_STATUS' });
    }

    if (!reversal && (eventType === 'screenout' || statusVal === 'screened_out')) {
      if (!Number.isFinite(numericReward) || numericReward <= 0) {
        return res.status(200).json({ success: true, ignored: 'SCREENOUT_NO_REWARD' });
      }
    }

    let finalAmount = Number.isFinite(numericReward) ? Math.abs(numericReward) : 0;
    const targetTxId = reversal && refId ? refId : conversionId;

    if (reversal && finalAmount <= 0 && targetTxId && isValidUid(uid)) {
      const origDocId = `Mooffers_${sanitizeDocId(targetTxId, 120)}_${sanitizeDocId(uid, 128)}`;
      const origSnap = await db.collection('completed_offers').doc(origDocId).get();
      if (origSnap.exists) {
        finalAmount = Math.abs(Number(origSnap.data()?.coins || 0));
      }
    }

    if (finalAmount <= 0) {
      return res.status(200).json({
        success: true,
        ignored: reversal ? 'REVERSAL_ZERO_OR_UNMATCHED' : 'ZERO_REWARD',
      });
    }

    const result = await processOfferPostback({
      uid,
      amount: reversal ? -finalAmount : finalAmount,
      network: 'Mooffers',
      offerId: targetTxId,
      isReversal: reversal,
      postbackIp: getClientIp(req),
      userOfferIp,
    });

    if (!result.ignoredReason) {
      const tag = isTest ? '🧪 [TEST] ' : '';
      console.log(
        result.reversal
          ? `${tag}⚠️ Mooffers CHARGEBACK: User ${uid} deducted ${result.coins} coins (ref: ${targetTxId}).`
          : `${tag}✅ Mooffers: User ${uid} credited with ${result.coins} coins (id: ${targetTxId}).`
      );
    }

    return res.status(200).json({ success: true });
  } catch (error) {
    console.error('❌ Mooffers Postback Error:', error.message);
    const code = error.statusCode || 500;
    return res.status(code).json({ success: false, error: 'POSTBACK_ERROR' });
  }
}

app.route('/upwall-postback')
  .get(postbackLimiter, handleUpwallPostback)
  .post(postbackLimiter, handleUpwallPostback);

app.route('/admantum-postback')
  .get(postbackLimiter, handleAdmantumPostback)
  .post(postbackLimiter, handleAdmantumPostback);

app.route('/mooffers-postback')
  .get(postbackLimiter, handleMooffersPostback)
  .post(postbackLimiter, handleMooffersPostback);

// ==========================================
// 2. مسار لوحة المتصدرين الآمن (مع حماية ضد Cache Stampede)
// ==========================================
let leaderboardCache = null;
let leaderboardCacheAt = 0;
let leaderboardInFlight = null;
const LEADERBOARD_CACHE_TTL_MS = 60 * 1000;

async function fetchLeaderboardCached() {
  const now = Date.now();
  if (leaderboardCache && (now - leaderboardCacheAt) < LEADERBOARD_CACHE_TTL_MS) {
    return leaderboardCache;
  }
  if (leaderboardInFlight) {
    return leaderboardInFlight;
  }

  leaderboardInFlight = (async () => {
    const snap = await db
      .collection('users')
      .where('isBanned', '==', false)
      .orderBy('coins', 'desc')
      .limit(20)
      .get();

    const list = snap.docs.map((doc, idx) => {
      const data = doc.data() || {};
      return {
        rank: idx + 1,
        username: String(data.username || 'Player').slice(0, 30),
        coins: Math.max(0, Number(data.coins || 0)),
        isVip: data.isVip === true,
      };
    });

    leaderboardCache = list;
    leaderboardCacheAt = Date.now();
    return list;
  })();

  try {
    return await leaderboardInFlight;
  } finally {
    leaderboardInFlight = null;
  }
}

app.get(
  '/api/leaderboard',
  preAuthIpLimiter,
  verifyFirebaseToken,
  userApiLimiter,
  async (req, res) => {
    try {
      const list = await fetchLeaderboardCached();
      return res.status(200).json({ success: true, leaderboard: list });
    } catch (err) {
      if (err && err.code === 9) {
        console.error('❌ Firestore Composite Index missing for /api/leaderboard (isBanned ASC, coins DESC).');
      } else {
        console.error('❌ /api/leaderboard Error:', err);
      }
      return res.status(500).json({ success: false, error: 'SERVER_ERROR' });
    }
  }
);

// ==========================================
// 3. مسارات VIP الذهبي والجواهر + إيقاف عملات AdMob القديمة
// ==========================================

// إعدادات الفيديو (تعيد 0 عملات سحب وتوجّه للنظام الجديد الخاص بجواهر VIP)
app.get(
  '/api/ad-config',
  preAuthIpLimiter,
  verifyFirebaseToken,
  userApiLimiter,
  async (req, res) => {
    try {
      const ipIntel = await inspectIpSecurity(req);
      return res.status(200).json({
        success: true,
        country: ipIntel.country,
        tier: 'vip_gems',
        rewardCoins: 0,
        vipGemsPerAd: VIP_GEMS_PER_AD,
        goldVipCostGems: VIP_GOLD_COST_GEMS,
        maxDailyAds: VIP_DAILY_AD_CAP,
        cooldownSeconds: Math.floor(VIP_AD_COOLDOWN_MS / 1000),
      });
    } catch (err) {
      console.error('❌ /api/ad-config Error:', err);
      return res.status(200).json({
        success: true,
        country: 'XX',
        tier: 'vip_gems',
        rewardCoins: 0,
        vipGemsPerAd: VIP_GEMS_PER_AD,
        goldVipCostGems: VIP_GOLD_COST_GEMS,
        maxDailyAds: VIP_DAILY_AD_CAP,
        cooldownSeconds: Math.floor(VIP_AD_COOLDOWN_MS / 1000),
      });
    }
  }
);

// إيقاف مسار إعلانات العملات القديم نهائياً لحماية حساب AdMob من مخالفات السياسة
app.post(
  '/api/claim-ad',
  preAuthIpLimiter,
  verifyAppCheck,
  verifyFirebaseToken,
  userApiLimiter,
  async (req, res) => {
    return res.status(410).json({
      success: false,
      error: 'AD_COINS_DISABLED_USE_VIP_GEMS',
      reward: 0,
      maxDailyAds: VIP_DAILY_AD_CAP,
      tier: 'vip_gems',
    });
  }
);

// 💎 إضافة جواهر VIP من إعلان فيديو مكتمل (5 جواهر • حد 15 يومياً • انتظار 3 دقائق • بدون عملات سحب)
app.post(
  '/api/vip/claim-gem-ad',
  preAuthIpLimiter,
  verifyAppCheck,
  verifyFirebaseToken,
  userApiLimiter,
  async (req, res) => {
    try {
      const uid = req.uid;
      const body = getSafeBody(req);
      const ipIntel = await inspectIpSecurity(req);
      const security = parseClientSecurityPayload(body, ipIntel);

      if (isVpnHardBlocked(uid, security)) {
        return res.status(403).json({ success: false, error: 'VPN_DETECTED' });
      }

      const today = getTodayUtcKey();
      const userRef = db.collection('users').doc(uid);
      const auditRef = userRef.collection('audit').doc('security');

      const result = await db.runTransaction(async (t) => {
        const userDoc = await t.get(userRef);
        if (!userDoc.exists) throw { status: 404, message: 'USER_NOT_FOUND' };

        const userData = userDoc.data() || {};
        if (userData.isBanned === true) throw { status: 403, message: 'USER_BANNED' };

        const prevCount = userData.vipAdsDate === today ? Number(userData.vipDailyAds || 0) : 0;
        if (prevCount >= VIP_DAILY_AD_CAP) {
          throw {
            status: 429,
            message: 'DAILY_LIMIT_REACHED',
            remainingSeconds: getSecondsUntilUtcMidnight(),
            dailyAdsWatched: prevCount,
            maxDailyAds: VIP_DAILY_AD_CAP,
          };
        }

        if (userData.lastVipAdAt && typeof userData.lastVipAdAt.toMillis === 'function') {
          const elapsedMs = Date.now() - userData.lastVipAdAt.toMillis();
          if (elapsedMs < VIP_AD_COOLDOWN_MS) {
            const remainingSeconds = Math.ceil((VIP_AD_COOLDOWN_MS - elapsedMs) / 1000);
            throw {
              status: 429,
              message: 'COOLDOWN',
              remainingSeconds,
              dailyAdsWatched: prevCount,
              maxDailyAds: VIP_DAILY_AD_CAP,
            };
          }
        }

        const currentGems = Math.max(0, Number(userData.gems || 0));
        const newGems = currentGems + VIP_GEMS_PER_AD;
        const newDailyAds = prevCount + 1;

        const auditDoc = await t.get(auditRef);
        const auditResult = buildAuditUpdate(
          auditDoc.exists ? auditDoc.data() : {},
          {
            sourceKey: null,
            ip: ipIntel.ip,
            country: ipIntel.country,
            extraFlags: security.flags,
            securitySnapshot: security.snapshot,
          }
        );

        const userUpdate = {
          gems: newGems,
          vipAdsDate: today,
          vipDailyAds: newDailyAds,
          lastVipAdAt: admin.firestore.FieldValue.serverTimestamp(),
          lastUpdate: admin.firestore.FieldValue.serverTimestamp(),
        };
        if (
          security.clientDeviceId &&
          (!userData.deviceId || userData.deviceId === 'unknown_device')
        ) {
          userUpdate.deviceId = security.clientDeviceId;
        }

        t.update(userRef, userUpdate);
        t.set(auditRef, auditResult.update, { merge: true });
        writeLedgerEntry(t, userRef, {
          type: 'vip_gem_ad',
          amount: VIP_GEMS_PER_AD,
          source: 'AdMob_VIP',
          ip: ipIntel.ip,
          meta: {
            currency: 'gems',
            dailyCount: newDailyAds,
            date: today,
            country: ipIntel.country,
          },
        });

        return {
          gemsAdded: VIP_GEMS_PER_AD,
          gems: newGems,
          dailyAdsWatched: newDailyAds,
          maxDailyAds: VIP_DAILY_AD_CAP,
          cooldownSeconds: Math.floor(VIP_AD_COOLDOWN_MS / 1000),
          isVip: userData.isVip === true,
        };
      });

      return res.status(200).json({ success: true, ...result });
    } catch (err) {
      if (err && err.status) {
        return res.status(err.status).json({
          success: false,
          error: err.message,
          remainingSeconds: err.remainingSeconds || 0,
          ...(err.dailyAdsWatched !== undefined ? { dailyAdsWatched: err.dailyAdsWatched } : {}),
          ...(err.maxDailyAds !== undefined ? { maxDailyAds: err.maxDailyAds } : {}),
        });
      }
      console.error('❌ /api/vip/claim-gem-ad Error:', err);
      return res.status(500).json({ success: false, error: 'SERVER_ERROR' });
    }
  }
);

// 👑 تفعيل عضوية VIP الذهبي مقابل 5,000 جوهرة داخل Transaction ذرية
app.post(
  '/api/vip/unlock',
  preAuthIpLimiter,
  verifyAppCheck,
  verifyFirebaseToken,
  userApiLimiter,
  async (req, res) => {
    try {
      const uid = req.uid;
      const clientIp = getClientIp(req);
      const userRef = db.collection('users').doc(uid);

      const result = await db.runTransaction(async (t) => {
        const userDoc = await t.get(userRef);
        if (!userDoc.exists) throw { status: 404, message: 'USER_NOT_FOUND' };

        const userData = userDoc.data() || {};
        if (userData.isBanned === true) throw { status: 403, message: 'USER_BANNED' };
        if (userData.isVip === true) throw { status: 400, message: 'ALREADY_VIP' };

        const currentGems = Math.max(0, Number(userData.gems || 0));
        if (currentGems < VIP_GOLD_COST_GEMS) {
          throw {
            status: 400,
            message: 'INSUFFICIENT_GEMS',
            gems: currentGems,
            required: VIP_GOLD_COST_GEMS,
          };
        }

        const remainingGems = currentGems - VIP_GOLD_COST_GEMS;

        t.update(userRef, {
          gems: remainingGems,
          isVip: true,
          vipActivatedAt: admin.firestore.FieldValue.serverTimestamp(),
          lastUpdate: admin.firestore.FieldValue.serverTimestamp(),
        });

        writeLedgerEntry(t, userRef, {
          type: 'vip_unlock',
          amount: -VIP_GOLD_COST_GEMS,
          source: 'GoldVIP',
          ip: clientIp,
          meta: { currency: 'gems' },
        });

        return {
          isVip: true,
          gems: remainingGems,
        };
      });

      leaderboardCache = null;
      return res.status(200).json({ success: true, ...result });
    } catch (err) {
      if (err && err.status) {
        return res.status(err.status).json({
          success: false,
          error: err.message,
          ...(err.gems !== undefined ? { gems: err.gems } : {}),
          ...(err.required !== undefined ? { required: err.required } : {}),
        });
      }
      console.error('❌ /api/vip/unlock Error:', err);
      return res.status(500).json({ success: false, error: 'SERVER_ERROR' });
    }
  }
);

// ==========================================
// 4. مسارات التطبيق المحمية (Server-Side + VPN Audit + Ledger)
// ==========================================

// 🎡 عجلة الحظ اليومية (كل 24 ساعة • اختيار الجائزة على السيرفر)
app.post(
  '/api/spin-wheel',
  preAuthIpLimiter,
  verifyAppCheck,
  verifyFirebaseToken,
  userApiLimiter,
  async (req, res) => {
    try {
      const uid = req.uid;
      const body = getSafeBody(req);
      const ipIntel = await inspectIpSecurity(req);
      const security = parseClientSecurityPayload(body, ipIntel);

      if (isVpnHardBlocked(uid, security)) {
        return res.status(403).json({ success: false, error: 'VPN_DETECTED' });
      }

      const userRef = db.collection('users').doc(uid);
      const wheelRef = userRef.collection('activity').doc('wheel');
      const auditRef = userRef.collection('audit').doc('security');

      const result = await db.runTransaction(async (t) => {
        const userDoc = await t.get(userRef);
        if (!userDoc.exists) throw { status: 404, message: 'USER_NOT_FOUND' };
        if (userDoc.data()?.isBanned === true) throw { status: 403, message: 'USER_BANNED' };

        const wheelDoc = await t.get(wheelRef);
        const wheelData = wheelDoc.exists ? (wheelDoc.data() || {}) : {};

        if (wheelData.last_daily_spin_time && typeof wheelData.last_daily_spin_time.toMillis === 'function') {
          const elapsedMs = Date.now() - wheelData.last_daily_spin_time.toMillis();
          if (elapsedMs < DAILY_COOLDOWN_MS) {
            const remainingSeconds = Math.ceil((DAILY_COOLDOWN_MS - elapsedMs) / 1000);
            throw { status: 429, message: 'COOLDOWN', remainingSeconds };
          }
        }

        const prizeIndex = pickWeightedIndex(WHEEL_WEIGHTS);
        const reward = WHEEL_PRIZES[prizeIndex];

        const auditDoc = await t.get(auditRef);
        const auditResult = buildAuditUpdate(
          auditDoc.exists ? auditDoc.data() : {},
          {
            sourceKey: 'wheel',
            earnedCoins: reward,
            ip: ipIntel.ip,
            country: ipIntel.country,
            extraFlags: security.flags,
            securitySnapshot: security.snapshot,
          }
        );

        t.update(userRef, {
          coins: admin.firestore.FieldValue.increment(reward),
          lastUpdate: admin.firestore.FieldValue.serverTimestamp(),
        });

        t.set(wheelRef, {
          last_daily_spin_time: admin.firestore.FieldValue.serverTimestamp(),
          last_reward: reward,
        }, { merge: true });

        t.set(auditRef, auditResult.update, { merge: true });
        writeLedgerEntry(t, userRef, {
          type: 'wheel',
          amount: reward,
          source: 'LuckyWheel',
          ip: ipIntel.ip,
          meta: { country: ipIntel.country },
        });

        return {
          prizeIndex,
          reward,
          remainingSeconds: Math.floor(DAILY_COOLDOWN_MS / 1000),
        };
      });

      return res.status(200).json({ success: true, ...result });
    } catch (err) {
      if (err && err.status) {
        return res.status(err.status).json({
          success: false,
          error: err.message,
          remainingSeconds: err.remainingSeconds || 0,
        });
      }
      console.error('❌ /api/spin-wheel Error:', err);
      return res.status(500).json({ success: false, error: 'SERVER_ERROR' });
    }
  }
);

// 🎫 بطاقة الحظ اليومية (كل 24 ساعة • اختيار الجائزة على السيرفر)
app.post(
  '/api/scratch-card',
  preAuthIpLimiter,
  verifyAppCheck,
  verifyFirebaseToken,
  userApiLimiter,
  async (req, res) => {
    try {
      const uid = req.uid;
      const body = getSafeBody(req);
      const ipIntel = await inspectIpSecurity(req);
      const security = parseClientSecurityPayload(body, ipIntel);

      if (isVpnHardBlocked(uid, security)) {
        return res.status(403).json({ success: false, error: 'VPN_DETECTED' });
      }

      const userRef = db.collection('users').doc(uid);
      const scratchRef = userRef.collection('activity').doc('scratch');
      const auditRef = userRef.collection('audit').doc('security');

      const result = await db.runTransaction(async (t) => {
        const userDoc = await t.get(userRef);
        if (!userDoc.exists) throw { status: 404, message: 'USER_NOT_FOUND' };
        if (userDoc.data()?.isBanned === true) throw { status: 403, message: 'USER_BANNED' };

        const scratchDoc = await t.get(scratchRef);
        const scratchData = scratchDoc.exists ? (scratchDoc.data() || {}) : {};

        if (scratchData.last_daily_scratch_time && typeof scratchData.last_daily_scratch_time.toMillis === 'function') {
          const elapsedMs = Date.now() - scratchData.last_daily_scratch_time.toMillis();
          if (elapsedMs < DAILY_COOLDOWN_MS) {
            const remainingSeconds = Math.ceil((DAILY_COOLDOWN_MS - elapsedMs) / 1000);
            throw { status: 429, message: 'COOLDOWN', remainingSeconds };
          }
        }

        const prizeIndex = pickWeightedIndex(SCRATCH_WEIGHTS);
        const reward = SCRATCH_PRIZES[prizeIndex];

        const auditDoc = await t.get(auditRef);
        const auditResult = buildAuditUpdate(
          auditDoc.exists ? auditDoc.data() : {},
          {
            sourceKey: 'scratch',
            earnedCoins: reward,
            ip: ipIntel.ip,
            country: ipIntel.country,
            extraFlags: security.flags,
            securitySnapshot: security.snapshot,
          }
        );

        t.update(userRef, {
          coins: admin.firestore.FieldValue.increment(reward),
          lastUpdate: admin.firestore.FieldValue.serverTimestamp(),
        });

        t.set(scratchRef, {
          last_daily_scratch_time: admin.firestore.FieldValue.serverTimestamp(),
          last_reward: reward,
        }, { merge: true });

        t.set(auditRef, auditResult.update, { merge: true });
        writeLedgerEntry(t, userRef, {
          type: 'scratch',
          amount: reward,
          source: 'LuckyCard',
          ip: ipIntel.ip,
          meta: { country: ipIntel.country },
        });

        return {
          reward,
          remainingSeconds: Math.floor(DAILY_COOLDOWN_MS / 1000),
        };
      });

      return res.status(200).json({ success: true, ...result });
    } catch (err) {
      if (err && err.status) {
        return res.status(err.status).json({
          success: false,
          error: err.message,
          remainingSeconds: err.remainingSeconds || 0,
        });
      }
      console.error('❌ /api/scratch-card Error:', err);
      return res.status(500).json({ success: false, error: 'SERVER_ERROR' });
    }
  }
);

// 🏆 تحديات الألعاب (الدخول اليومي + إتمام 5 عروض)
app.post(
  '/api/claim-challenge',
  preAuthIpLimiter,
  verifyAppCheck,
  verifyFirebaseToken,
  userApiLimiter,
  async (req, res) => {
    try {
      const uid = req.uid;
      const body = getSafeBody(req);
      const ipIntel = await inspectIpSecurity(req);
      const security = parseClientSecurityPayload(body, ipIntel);

      if (isVpnHardBlocked(uid, security)) {
        return res.status(403).json({ success: false, error: 'VPN_DETECTED' });
      }

      const type = String(body.type || '').trim();
      const today = getTodayUtcKey();

      if (!['daily_login', 'five_offers'].includes(type)) {
        return res.status(400).json({ success: false, error: 'INVALID_CHALLENGE' });
      }

      const userRef = db.collection('users').doc(uid);
      const challengeRef = userRef.collection('activity').doc('challenges');
      const auditRef = userRef.collection('audit').doc('security');

      const result = await db.runTransaction(async (t) => {
        const userDoc = await t.get(userRef);
        if (!userDoc.exists) throw { status: 404, message: 'USER_NOT_FOUND' };
        if (userDoc.data()?.isBanned === true) throw { status: 403, message: 'USER_BANNED' };

        const chDoc = await t.get(challengeRef);
        const chData = chDoc.exists ? (chDoc.data() || {}) : {};

        let reward = 0;
        const updates = { updatedAt: admin.firestore.FieldValue.serverTimestamp() };

        if (type === 'daily_login') {
          if (chData.last_login_date === today) {
            throw { status: 400, message: 'ALREADY_CLAIMED' };
          }
          reward = 5;
          updates.last_login_date = today;
        } else if (type === 'five_offers') {
          if (chData.five_offers_claimed === true) {
            throw { status: 400, message: 'ALREADY_CLAIMED' };
          }
          if (Number(chData.monlix_count || 0) < 5) {
            throw { status: 400, message: 'NOT_ELIGIBLE' };
          }
          reward = 300;
          updates.five_offers_claimed = true;
        }

        const auditDoc = await t.get(auditRef);
        const auditResult = buildAuditUpdate(
          auditDoc.exists ? auditDoc.data() : {},
          {
            sourceKey: 'challenge',
            earnedCoins: reward,
            ip: ipIntel.ip,
            country: ipIntel.country,
            extraFlags: security.flags,
            securitySnapshot: security.snapshot,
          }
        );

        t.update(userRef, {
          coins: admin.firestore.FieldValue.increment(reward),
          lastUpdate: admin.firestore.FieldValue.serverTimestamp(),
        });

        t.set(challengeRef, updates, { merge: true });
        t.set(auditRef, auditResult.update, { merge: true });
        writeLedgerEntry(t, userRef, {
          type: `challenge_${type}`,
          amount: reward,
          source: 'GamingChallenge',
          ip: ipIntel.ip,
          meta: { country: ipIntel.country },
        });

        return { reward };
      });

      return res.status(200).json({ success: true, ...result });
    } catch (err) {
      if (err && err.status) {
        return res.status(err.status).json({ success: false, error: err.message });
      }
      console.error('❌ /api/claim-challenge Error:', err);
      return res.status(500).json({ success: false, error: 'SERVER_ERROR' });
    }
  }
);

// 🤝 تطبيق كود الإحالة (محمي بـ uid + email + deviceId + IP + إحالات لا نهائية بدون تصادم حتى مع ملايين الاستخدامات)
app.post(
  '/api/apply-referral',
  preAuthIpLimiter,
  verifyAppCheck,
  verifyFirebaseToken,
  userApiLimiter,
  async (req, res) => {
    try {
      const uid = req.uid;
      const body = getSafeBody(req);
      const ipIntel = await inspectIpSecurity(req);
      const security = parseClientSecurityPayload(body, ipIntel);

      if (isVpnHardBlocked(uid, security)) {
        return res.status(403).json({ success: false, error: 'VPN_DETECTED' });
      }

      const inputCode = String(body.code || '').trim().toUpperCase();
      if (!/^[A-Z0-9_-]{4,32}$/.test(inputCode)) {
        return res.status(400).json({ success: false, error: 'INVALID_CODE' });
      }

      // 1) جلب بيانات صاحب الكود من الكاش السريع (خارج الـ Transaction لمنع أي تصادم أو بطء)
      const referrerInfo = await resolveReferrerByCode(inputCode);
      if (!referrerInfo) {
        return res.status(404).json({ success: false, error: 'CODE_NOT_FOUND' });
      }
      if (referrerInfo.uid === uid) {
        return res.status(400).json({ success: false, error: 'SELF_REFERRAL' });
      }
      if (referrerInfo.isBanned) {
        return res.status(400).json({ success: false, error: 'INVALID_CODE' });
      }

      const validIp = ipIntel.ip && ipIntel.ip !== 'unknown' ? ipIntel.ip : '';
      if (validIp && referrerInfo.lastIp && referrerInfo.lastIp === validIp) {
        return res.status(400).json({ success: false, error: 'SELF_REFERRAL' });
      }

      const today = getTodayUtcKey();
      const userRef = db.collection('users').doc(uid);
      const userAuditRef = userRef.collection('audit').doc('security');
      const uidClaimRef = db.collection('referral_claims').doc(`uid_${sanitizeDocId(uid, 128)}`);
      const emailClaimRef = req.userEmail
        ? db.collection('referral_claims').doc(`email_${sha256(req.userEmail)}`)
        : null;
      const ipDailyClaimRef = validIp
        ? db.collection('referral_claims').doc(`ip_${sha256(validIp)}_${today}`)
        : null;

      // 2) Transaction خاصة بالمستخدم الجديد فقط (صفر تصادم على مستند صاحب الكود مهما زاد عدد المستخدمين)
      await db.runTransaction(async (t) => {
        const userDoc = await t.get(userRef);
        if (!userDoc.exists) throw { status: 404, message: 'USER_NOT_FOUND' };

        const userData = userDoc.data() || {};
        if (userData.isBanned === true) throw { status: 403, message: 'USER_BANNED' };
        if (userData.hasUsedReferral === true) throw { status: 400, message: 'ALREADY_USED' };
        if (userData.referralCode === inputCode) throw { status: 400, message: 'SELF_REFERRAL' };

        const storedDeviceId = sanitizeDeviceId(userData.deviceId);
        const effectiveDeviceId = storedDeviceId || security.clientDeviceId;
        if (!effectiveDeviceId) {
          throw { status: 400, message: 'INVALID_DEVICE' };
        }

        // منع إحالة نفس الجهاز الخاص بصاحب الكود
        if (referrerInfo.deviceId && referrerInfo.deviceId === effectiveDeviceId) {
          throw { status: 400, message: 'SELF_REFERRAL' };
        }

        const deviceClaimRef = db
          .collection('referral_claims')
          .doc(`dev_${sha256(effectiveDeviceId)}`);

        const [uidClaimDoc, emailClaimDoc, deviceClaimDoc, ipClaimDoc, userAuditDoc] =
          await Promise.all([
            t.get(uidClaimRef),
            emailClaimRef ? t.get(emailClaimRef) : Promise.resolve(null),
            t.get(deviceClaimRef),
            ipDailyClaimRef ? t.get(ipDailyClaimRef) : Promise.resolve(null),
            t.get(userAuditRef),
          ]);

        if (uidClaimDoc.exists) throw { status: 400, message: 'ALREADY_USED' };
        if (emailClaimDoc && emailClaimDoc.exists) throw { status: 400, message: 'ALREADY_USED' };
        if (deviceClaimDoc.exists) throw { status: 400, message: 'ALREADY_USED' };

        let prevIpDayCount = 0;
        if (ipClaimDoc && ipClaimDoc.exists) {
          prevIpDayCount = Number(ipClaimDoc.data()?.count || 0);
          if (prevIpDayCount >= MAX_REFERRAL_CLAIMS_PER_IP_DAY) {
            throw { status: 429, message: 'IP_REFERRAL_LIMIT' };
          }
        }

        const extraFlags = [...security.flags];
        if (storedDeviceId && security.clientDeviceId && storedDeviceId !== security.clientDeviceId) {
          extraFlags.push('DEVICE_ID_MISMATCH');
        }

        const userAuditResult = buildAuditUpdate(
          userAuditDoc.exists ? userAuditDoc.data() : {},
          {
            sourceKey: 'referral',
            earnedCoins: 100,
            ip: ipIntel.ip,
            country: ipIntel.country,
            extraFlags,
            securitySnapshot: security.snapshot,
          }
        );

        const claimMeta = {
          uid,
          referrerUid: referrerInfo.uid,
          code: inputCode,
          ip: ipIntel.ip,
          country: ipIntel.country,
          createdAt: admin.firestore.FieldValue.serverTimestamp(),
        };

        t.set(uidClaimRef, claimMeta);
        if (emailClaimRef) t.set(emailClaimRef, claimMeta);
        t.set(deviceClaimRef, claimMeta);
        if (ipDailyClaimRef) {
          t.set(ipDailyClaimRef, {
            count: prevIpDayCount + 1,
            lastUid: uid,
            updatedAt: admin.firestore.FieldValue.serverTimestamp(),
          }, { merge: true });
        }

        const userUpdate = {
          coins: admin.firestore.FieldValue.increment(100),
          hasUsedReferral: true,
          lastUpdate: admin.firestore.FieldValue.serverTimestamp(),
        };
        if (!storedDeviceId && security.clientDeviceId) {
          userUpdate.deviceId = security.clientDeviceId;
        }

        t.update(userRef, userUpdate);
        t.set(userAuditRef, userAuditResult.update, { merge: true });

        writeLedgerEntry(t, userRef, {
          type: 'referral_bonus',
          amount: 100,
          source: 'Referral',
          ip: ipIntel.ip,
          meta: { referrerUid: referrerInfo.uid, code: inputCode, country: ipIntel.country },
        });
      });

      // 3) إضافة مكافأة صاحب الكود (+50 عملة) عبر نظام التجميع الذكي بدون أي تصادم
      queueReferrerReward({
        referrerUid: referrerInfo.uid,
        code: inputCode,
        referredUid: uid,
        ip: ipIntel.ip,
      });

      return res.status(200).json({ success: true, reward: 100 });
    } catch (err) {
      if (err && err.status) {
        return res.status(err.status).json({ success: false, error: err.message });
      }
      console.error('❌ /api/apply-referral Error:', err);
      return res.status(500).json({ success: false, error: 'SERVER_ERROR' });
    }
  }
);

// 💳 سحب الجوائز عبر السيرفر + أولوية VIP + تقرير تدقيق شامل (VPN & Security Signals)
app.post(
  '/api/redeem',
  preAuthIpLimiter,
  verifyAppCheck,
  verifyFirebaseToken,
  userApiLimiter,
  async (req, res) => {
    try {
      const uid = req.uid;
      const body = getSafeBody(req);
      const ipIntel = await inspectIpSecurity(req);
      const security = parseClientSecurityPayload(body, ipIntel);

      if (isVpnHardBlocked(uid, security)) {
        return res.status(403).json({ success: false, error: 'VPN_DETECTED' });
      }

      const rewardId = String(body.rewardId || '').trim();
      if (!Object.prototype.hasOwnProperty.call(REWARDS_CATALOG, rewardId)) {
        return res.status(400).json({ success: false, error: 'INVALID_REWARD' });
      }
      const reward = REWARDS_CATALOG[rewardId];

      let accountInfo = 'In-App Inventory';
      let normalizedAccountKey = '';

      if (reward.requiresEmail) {
        accountInfo = String(body.accountInfo || '')
          .replace(CONTROL_CHARS_REGEX, ' ')
          .trim()
          .toLowerCase()
          .slice(0, 200);

        if (accountInfo.length < 4 || !isValidEmail(accountInfo)) {
          return res.status(400).json({ success: false, error: 'INVALID_EMAIL' });
        }
        normalizedAccountKey = accountInfo;
      }

      // فحص الحساب المشترك فقط لـ PayPal (حتى لا يُعطى إنذار كاذب لأكواد المخزون)
      const sharedAccountUsers = [];
      if (reward.requiresEmail && normalizedAccountKey) {
        try {
          const sameAccSnap = await db
            .collection('redemption_requests')
            .where('accountInfoNormalized', '==', normalizedAccountKey)
            .limit(5)
            .get();
          sameAccSnap.docs.forEach((doc) => {
            const otherUid = doc.data()?.userId;
            if (otherUid && otherUid !== uid && !sharedAccountUsers.includes(otherUid)) {
              sharedAccountUsers.push(otherUid);
            }
          });

          if (sharedAccountUsers.length === 0) {
            const legacyAccSnap = await db
              .collection('redemption_requests')
              .where('accountInfo', '==', accountInfo)
              .limit(5)
              .get();
            legacyAccSnap.docs.forEach((doc) => {
              const otherUid = doc.data()?.userId;
              if (otherUid && otherUid !== uid && !sharedAccountUsers.includes(otherUid)) {
                sharedAccountUsers.push(otherUid);
              }
            });
          }
        } catch (_) {}
      }

      const requestId = `REQ-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
      const userRef = db.collection('users').doc(uid);
      const auditRef = userRef.collection('audit').doc('security');
      const reqRef = db.collection('redemption_requests').doc(requestId);
      const redemptionAuditRef = db.collection('redemption_audits').doc(requestId);

      // فحص تعدد الحسابات على نفس deviceId (سواء المخزّن أو القادم مع الطلب)
      let sameDeviceUsersCount = 1;
      try {
        const preUserDoc = await userRef.get();
        const storedDevId = sanitizeDeviceId(preUserDoc.data()?.deviceId);
        const deviceIdsToCheck = Array.from(
          new Set([storedDevId, security.clientDeviceId].filter(Boolean))
        );
        const uniqueUids = new Set([uid]);
        for (const devId of deviceIdsToCheck) {
          const sameDevSnap = await db
            .collection('users')
            .where('deviceId', '==', devId)
            .limit(5)
            .get();
          sameDevSnap.docs.forEach((doc) => uniqueUids.add(doc.id));
        }
        sameDeviceUsersCount = uniqueUids.size;
      } catch (_) {}

      await db.runTransaction(async (t) => {
        const userDoc = await t.get(userRef);
        if (!userDoc.exists) throw { status: 404, message: 'USER_NOT_FOUND' };

        const userData = userDoc.data() || {};
        if (userData.isBanned === true) throw { status: 403, message: 'USER_BANNED' };

        const serverCoins = Number(userData.coins || 0);
        if (!Number.isFinite(serverCoins) || serverCoins < reward.cost) {
          throw { status: 400, message: 'INSUFFICIENT_COINS' };
        }

        const isVip = userData.isVip === true;
        const priority = isVip ? 'vip' : 'normal';
        const storedDeviceId = sanitizeDeviceId(userData.deviceId);
        const extraFlags = [...security.flags];
        if (storedDeviceId && security.clientDeviceId && storedDeviceId !== security.clientDeviceId) {
          extraFlags.push('DEVICE_ID_MISMATCH');
        }

        const auditDoc = await t.get(auditRef);
        const auditResult = buildAuditUpdate(
          auditDoc.exists ? auditDoc.data() : {},
          {
            sourceKey: null,
            redeemedCoins: reward.cost,
            ip: ipIntel.ip,
            country: ipIntel.country,
            extraFlags,
            securitySnapshot: security.snapshot,
          }
        );

        const riskFlags = new Set(auditResult.flags);
        if (sharedAccountUsers.length > 0) riskFlags.add('SHARED_PAYOUT_ACCOUNT');
        if (sameDeviceUsersCount > 1) riskFlags.add('MULTI_ACCOUNT_DEVICE');

        const netEarned = Math.max(0, auditResult.totalEarned - auditResult.chargebackCoins);
        if (auditResult.totalRedeemed > netEarned + 100) {
          riskFlags.add('BALANCE_MISMATCH');
        }

        const flagList = Array.from(riskFlags);
        let riskLevel = 'LOW';
        if (
          flagList.includes('HAS_CHARGEBACK') ||
          flagList.includes('SHARED_PAYOUT_ACCOUNT') ||
          flagList.includes('MULTI_ACCOUNT_DEVICE') ||
          flagList.includes('BALANCE_MISMATCH') ||
          flagList.includes('RAPID_COUNTRY_SWITCH') ||
          flagList.includes('VPN_OR_PROXY_IP') ||
          flagList.includes('CLIENT_VPN_SIGNAL') ||
          flagList.includes('ROOT_OR_EMULATOR') ||
          flagList.includes('DEVICE_ID_MISMATCH')
        ) {
          riskLevel = 'HIGH';
        } else if (flagList.length > 0) {
          riskLevel = 'MEDIUM';
        }

        const userUpdate = {
          coins: serverCoins - reward.cost,
          lastUpdate: admin.firestore.FieldValue.serverTimestamp(),
        };
        if (!storedDeviceId && security.clientDeviceId) {
          userUpdate.deviceId = security.clientDeviceId;
        }

        t.update(userRef, userUpdate);

        t.set(reqRef, {
          userId: uid,
          userEmail: req.userEmail || 'Unknown',
          rewardId,
          title: reward.title,
          category: reward.category,
          imageUrl: reward.imageUrl,
          cost: reward.cost,
          accountInfo,
          accountInfoNormalized: normalizedAccountKey,
          isVip,
          priority,
          riskLevel,
          status: 'pending',
          redemptionCode: 'Pending',
          createdAt: admin.firestore.FieldValue.serverTimestamp(),
        });

        t.set(auditRef, auditResult.update, { merge: true });
        writeLedgerEntry(t, userRef, {
          type: 'redeem',
          amount: -reward.cost,
          source: rewardId,
          ip: ipIntel.ip,
          meta: { requestId, accountInfo, country: ipIntel.country, isVip, priority },
        });

        t.set(redemptionAuditRef, {
          requestId,
          userId: uid,
          userEmail: req.userEmail || 'Unknown',
          deviceId: storedDeviceId || security.clientDeviceId || 'unknown_device',
          clientDeviceId: security.clientDeviceId || '',
          rewardId,
          cost: reward.cost,
          accountInfo,
          isVip,
          priority,
          requestIp: ipIntel.ip,
          requestCountry: ipIntel.country,
          recentCountries: auditResult.recentCountries,
          securitySignals: security.snapshot,
          riskLevel,
          riskFlags: flagList,
          sharedAccountUsers,
          sameDeviceUsersCount,
          uniqueIpCount: auditResult.uniqueIpCount,
          ipChangeCount: auditResult.ipChangeCount,
          totalEarnedTracked: auditResult.totalEarned,
          totalRedeemedTracked: auditResult.totalRedeemed,
          chargebackCount: auditResult.chargebackCount,
          chargebackCoins: auditResult.chargebackCoins,
          unrecoveredChargebackDebt: auditResult.unrecoveredChargebackDebt,
          earnedBreakdown: auditResult.earnedBreakdown,
          balanceBeforeRedeem: serverCoins,
          balanceAfterRedeem: serverCoins - reward.cost,
          createdAt: admin.firestore.FieldValue.serverTimestamp(),
        });
      });

      return res.status(200).json({ success: true, requestId });
    } catch (err) {
      if (err && err.status) {
        return res.status(err.status).json({ success: false, error: err.message });
      }
      console.error('❌ /api/redeem Error:', err);
      return res.status(500).json({ success: false, error: 'SERVER_ERROR' });
    }
  }
);

// 🎫 إنشاء تذكرة دعم عبر السيرفر (تذكرة مفتوحة واحدة كحد أقصى + مهلة 24 ساعة حتى بعد الإغلاق)
app.post(
  '/api/support/create-ticket',
  preAuthIpLimiter,
  verifyAppCheck,
  verifyFirebaseToken,
  userApiLimiter,
  async (req, res) => {
    try {
      const uid = req.uid;
      const body = getSafeBody(req);

      const rawSubject = String(body.subject || '')
        .replace(CONTROL_CHARS_REGEX, ' ')
        .trim();
      const rawMessage = String(body.message || '')
        .replace(MESSAGE_CONTROL_CHARS_REGEX, '')
        .trim();

      if (
        rawSubject.length < 3 ||
        rawSubject.length > 150 ||
        rawMessage.length < 3 ||
        rawMessage.length > 2000
      ) {
        return res.status(400).json({ success: false, error: 'INVALID_INPUT' });
      }

      const userRef = db.collection('users').doc(uid);
      const supportActivityRef = userRef.collection('activity').doc('support');
      const userTicketsQuery = db
        .collection('support_tickets')
        .where('userId', '==', uid)
        .limit(30);

      const result = await db.runTransaction(async (t) => {
        const [userDoc, supportDoc, ticketsSnap] = await Promise.all([
          t.get(userRef),
          t.get(supportActivityRef),
          t.get(userTicketsQuery),
        ]);

        if (!userDoc.exists) throw { status: 404, message: 'USER_NOT_FOUND' };
        const userData = userDoc.data() || {};
        if (userData.isBanned === true) {
          throw { status: 403, message: 'USER_BANNED' };
        }

        const supportData = supportDoc.exists ? (supportDoc.data() || {}) : {};
        const seenIds = new Set();
        let latestTicketCreatedMs = 0;

        // 1) منع فتح تذكرة جديدة طالما توجد تذكرة غير مغلقة
        for (const doc of ticketsSnap.docs) {
          seenIds.add(doc.id);
          const data = doc.data() || {};
          if (data.status !== 'Closed') {
            throw {
              status: 409,
              message: 'OPEN_TICKET_EXISTS',
              activeTicketId: doc.id,
            };
          }
          if (data.createdAt && typeof data.createdAt.toMillis === 'function') {
            latestTicketCreatedMs = Math.max(
              latestTicketCreatedMs,
              data.createdAt.toMillis()
            );
          }
        }

        if (
          typeof supportData.lastTicketId === 'string' &&
          supportData.lastTicketId &&
          !seenIds.has(supportData.lastTicketId)
        ) {
          const lastTicketDoc = await t.get(
            db.collection('support_tickets').doc(supportData.lastTicketId)
          );
          if (lastTicketDoc.exists && lastTicketDoc.data()?.status !== 'Closed') {
            throw {
              status: 409,
              message: 'OPEN_TICKET_EXISTS',
              activeTicketId: lastTicketDoc.id,
            };
          }
        }

        // 2) فرض مهلة 24 ساعة منذ آخر تذكرة أُنشئت (حتى لو أغلقها المستخدم فوراً)
        let lastTicketMs = latestTicketCreatedMs;
        if (
          supportData.lastTicketAt &&
          typeof supportData.lastTicketAt.toMillis === 'function'
        ) {
          lastTicketMs = Math.max(
            lastTicketMs,
            supportData.lastTicketAt.toMillis()
          );
        }

        if (lastTicketMs > 0) {
          const elapsedMs = Date.now() - lastTicketMs;
          if (elapsedMs < SUPPORT_TICKET_COOLDOWN_MS) {
            const remainingSeconds = Math.ceil(
              (SUPPORT_TICKET_COOLDOWN_MS - elapsedMs) / 1000
            );
            throw {
              status: 429,
              message: 'TICKET_COOLDOWN',
              remainingSeconds,
            };
          }
        }

        const senderName =
          String(userData.username || 'Player')
            .replace(CONTROL_CHARS_REGEX, ' ')
            .trim()
            .slice(0, 100) || 'Player';
        const userEmail =
          req.userEmail ||
          String(userData.email || 'Unknown').trim().toLowerCase().slice(0, 120);

        const ticketRef = db.collection('support_tickets').doc();
        const msgRef = ticketRef.collection('messages').doc();
        const nowTs = admin.firestore.FieldValue.serverTimestamp();

        t.set(ticketRef, {
          userId: uid,
          userEmail,
          subject: rawSubject,
          status: 'Open',
          createdAt: nowTs,
          updatedAt: nowTs,
        });

        t.set(msgRef, {
          senderId: uid,
          senderName,
          text: rawMessage,
          timestamp: nowTs,
          createdAt: nowTs,
        });

        t.set(
          supportActivityRef,
          {
            lastTicketAt: nowTs,
            lastTicketId: ticketRef.id,
            totalTickets: admin.firestore.FieldValue.increment(1),
          },
          { merge: true }
        );

        return { ticketId: ticketRef.id };
      });

      return res.status(200).json({ success: true, ...result });
    } catch (err) {
      if (err && err.status) {
        return res.status(err.status).json({
          success: false,
          error: err.message,
          ...(err.remainingSeconds !== undefined
            ? { remainingSeconds: err.remainingSeconds }
            : {}),
          ...(err.activeTicketId ? { activeTicketId: err.activeTicketId } : {}),
        });
      }
      console.error('❌ /api/support/create-ticket Error:', err);
      return res.status(500).json({ success: false, error: 'SERVER_ERROR' });
    }
  }
);

// 🗑️ حذف الحساب بالكامل من السيرفر (متوافق مع سياسة Google Play بدون عرقلة App Check)
app.post(
  '/api/delete-account',
  preAuthIpLimiter,
  verifyFirebaseToken,
  userApiLimiter,
  async (req, res) => {
    try {
      const uid = req.uid;
      const userRef = db.collection('users').doc(uid);
      const userDoc = await userRef.get();

      if (userDoc.exists && userDoc.data()?.isBanned === true) {
        return res.status(403).json({ success: false, error: 'USER_BANNED' });
      }

      await deleteCollectionInChunks(userRef.collection('activity'));
      await deleteCollectionInChunks(userRef.collection('ledger'));
      await deleteCollectionInChunks(userRef.collection('audit'));
      await userRef.delete();

      while (true) {
        const ticketsSnap = await db
          .collection('support_tickets')
          .where('userId', '==', uid)
          .limit(50)
          .get();
        if (ticketsSnap.empty) break;

        for (const ticketDoc of ticketsSnap.docs) {
          await deleteCollectionInChunks(ticketDoc.ref.collection('messages'));
          await ticketDoc.ref.delete();
        }
        if (ticketsSnap.size < 50) break;
      }

      try {
        await admin.auth().deleteUser(uid);
      } catch (authErr) {
        if (authErr?.code !== 'auth/user-not-found') throw authErr;
      }

      leaderboardCache = null;

      console.log(`🗑️ Account permanently deleted: ${uid}`);
      return res.status(200).json({ success: true });
    } catch (err) {
      console.error('❌ /api/delete-account Error:', err);
      return res.status(500).json({ success: false, error: 'SERVER_ERROR' });
    }
  }
);

// معالج أخطاء عام لمنع تسريب أي stack trace من السيرفر
app.use((err, req, res, next) => {
  console.error('❌ Unhandled Server Error:', err);
  return res.status(500).json({ success: false, error: 'SERVER_ERROR' });
});

const PORT = process.env.PORT || 3000;
const server = app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});

// إغلاق نظيف للسيرفر مع تفريغ أي مكافآت إحالة معلّقة قبل الإيقاف حتى لا تضيع أي عملة
function gracefulShutdown(signal) {
  console.log(`🛑 Received ${signal}, closing HTTP server gracefully...`);
  server.close(async () => {
    try {
      await flushReferrerRewards();
    } catch (err) {
      console.error('⚠️ Shutdown referrer flush warning:', err.message);
    }
    console.log('✅ HTTP server closed cleanly.');
    process.exit(0);
  });
  setTimeout(() => {
    console.error('⚠️ Forced shutdown after timeout.');
    process.exit(1);
  }, 15000).unref();
}

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
