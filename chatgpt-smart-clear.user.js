// ==UserScript==
// @name         ChatGPT Smart Clear — Sensitive Scanner & Storage
// @namespace    https://chatgpt.com/
// @version      0.9.0
// @description  Local scanner for sensitive data in ChatGPT conversations (masked / reveal-on-demand, delete) + Library storage inventory.
// @homepageURL  https://github.com/latuyenliet/chatgpt-smart-clear
// @downloadURL  https://raw.githubusercontent.com/latuyenliet/chatgpt-smart-clear/main/chatgpt-smart-clear.user.js
// @updateURL    https://raw.githubusercontent.com/latuyenliet/chatgpt-smart-clear/main/chatgpt-smart-clear.user.js
// @match        https://chatgpt.com/*
// @grant        none
// @run-at       document-start
// ==/UserScript==

/* ============================== CORE: scanner ============================== */
(function (root) {
  'use strict';

  const SEVERITY_RANK = { info: 1, review: 2, high: 3, critical: 4 };
  const PLACEHOLDER = /^(?:YOUR[_ -]|REPLACE(?:_|\s)|CHANGE[_ -]?ME|CHANGEME|EXAMPLE|DUMMY|FAKE|TEST(?:[_-]|$)|XXX+|<|\*{3,}|X{6,}|REDACTED|REMOVED|NOTREAL)/i;
  const MAX_SAMPLES = 25;

  // Obvious test/demo markers. Deliberately NOT a bare "test": random real keys could contain it.
  const FAKE_RE = /(?:fake|dummy|example|sample|placeholder|change[-_ ]?me|not[-_ ]?for[-_ ]?prod|test[-_ ]?only|ci[-_ ]?only|migration[-_ ]?test|redacted|xxxx|1234567890|0123456789)/i;

  function isPlaceholder(value) {
    const v = String(value || '').trim();
    return !v || PLACEHOLDER.test(v) || FAKE_RE.test(v) || /^(?:\.{3,}|\[redacted\]|\[placeholder\])$/i.test(v);
  }

  function entropy(str) {
    const freq = {};
    for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
    let h = 0;
    for (const k of Object.keys(freq)) { const p = freq[k] / str.length; h -= p * Math.log2(p); }
    return h;
  }

  // A reference to a secret (shell var, function call, attribute access) is not a secret.
  function codeLike(v) {
    return /^[$%{<(\[@]/.test(v)
      || /[(){}<>\\|]/.test(v)
      || /^(?:os|process|env|self|this|args|config|settings|req|request|ctx|data|params|secrets?|vault|context|app)\./i.test(v)
      || /\.(?:get|getenv|environ|env|headers|default|value)\b/i.test(v);
  }

  // Does this value look like a real literal secret? kind: 'password' | 'token'
  function secretLiteral(value, kind) {
    const v = String(value || '').trim().replace(/^["'`]+|["'`]+$/g, '');
    if (v.length < 8) return false;
    if (isPlaceholder(v) || codeLike(v)) return false;
    const hasDigit = /\d/.test(v);
    const hasLower = /[a-z]/.test(v);
    const hasUpper = /[A-Z]/.test(v);
    const hasSymbol = /[^A-Za-z0-9_.\-]/.test(v);
    if (/^[A-Za-z_][A-Za-z0-9_.\-]*$/.test(v) && !hasDigit) return false; // identifier / plain words
    if (kind === 'token') {
      return v.length >= 16 && hasDigit && (hasLower || hasUpper) && entropy(v) >= 3.0;
    }
    return (hasDigit + hasLower + hasUpper + hasSymbol) >= 2;
  }

  function dbUrlOk(v) {
    const m = String(v).match(/^[a-z0-9+]+:\/\/[^:/@\s]+:([^@\s]+)@/i);
    if (!m) return false;
    let pw = m[1];
    try { pw = decodeURIComponent(pw); } catch {}
    return secretLiteral(pw, 'password');
  }

  function pemOk(v) {
    const body = String(v).replace(/-----[^-]+-----/g, '').replace(/\\[nr]|\s/g, '');
    return /^[A-Za-z0-9+/=]{64,}$/.test(body) && new Set(body).size >= 16;
  }

  function contextAround(text, start, end, radius = 100) {
    return text.slice(Math.max(0, start - radius), Math.min(text.length, end + radius)).toLowerCase();
  }

  function hasContext(context, words) {
    return words.some((word) => context.includes(word));
  }

  function luhnValid(value) {
    const digits = value.replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 19) return false;
    let sum = 0;
    let doubleDigit = false;
    for (let i = digits.length - 1; i >= 0; i -= 1) {
      let n = Number(digits[i]);
      if (doubleDigit) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      doubleDigit = !doubleDigit;
    }
    return sum % 10 === 0;
  }

  // Masked preview: first 3 ... last 3 (shorter values reveal less). Full value is never stored.
  function maskValue(value, category) {
    const v = String(value || '').trim();
    if (/^-----BEGIN/.test(v)) return '[PEM private-key block]';
    if (category === 'crypto_seed_phrase') {
      const words = v.split(/\s+/);
      return `${words[0].slice(0, 2)}… (${words.length} words)`;
    }
    if (category === 'payment_card_number') return `•••• ${v.replace(/\D/g, '').slice(-4)}`;
    if (category === 'card_cvv') return '•••';
    if (category === 'personal_email') {
      const at = v.indexOf('@');
      return at > 0 ? `${v.slice(0, Math.min(2, at))}…${v.slice(at)}` : `${v.slice(0, 2)}...`;
    }
    if (v.length >= 14) return `${v.slice(0, 3)}...${v.slice(-3)}`;
    if (v.length >= 8) return `${v.slice(0, 2)}...${v.slice(-2)}`;
    return `${v.slice(0, 1)}***`;
  }

  function severityForEnvName(name) {
    const key = String(name || '').toUpperCase();
    if (/PRIVATE_KEY|SEED|MNEMONIC|PASSWORD|PASSWD|DATABASE_URL|DB_URL|CONNECTION_STRING|SERVICE_ROLE/.test(key)) return 'critical';
    if (/API_KEY|ACCESS_TOKEN|SECRET|BOT_TOKEN|CLIENT_SECRET|AUTH_TOKEN/.test(key)) return 'high';
    return 'review';
  }

  function addFinding(map, category, severity, confidence, reason, masked, raw) {
    const current = map.get(category) || { category, severity, confidence, count: 0, reasons: new Set(), samples: new Map() };
    if (SEVERITY_RANK[severity] > SEVERITY_RANK[current.severity]) current.severity = severity;
    current.confidence = Math.max(current.confidence, confidence);
    current.count += 1;
    current.reasons.add(reason);
    const key = raw || masked;
    if (masked && current.samples.size < MAX_SAMPLES && !current.samples.has(key)) {
      current.samples.set(key, { masked, severity, raw: String(raw || '').slice(0, 2000) });
    }
    map.set(category, current);
  }

  function finalizeFinding(f) {
    return {
      category: f.category, severity: f.severity, confidence: f.confidence, count: f.count,
      reasons: [...f.reasons],
      samples: [...f.samples.values()],
    };
  }

  function scanText(input) {
    const text = typeof input === 'string' ? input : '';
    const findings = new Map();
    const seenSpans = new Set();
    if (!text) return [];

    function apply(regex, config) {
      regex.lastIndex = 0;
      let match;
      while ((match = regex.exec(text)) !== null) {
        const value = config.valueFrom ? config.valueFrom(match) : (match[config.group || 0] || match[0]);
        if (!value || isPlaceholder(value)) {
          if (match[0].length === 0) regex.lastIndex += 1;
          continue;
        }
        const localIndex = match[0].indexOf(value);
        const start = match.index + Math.max(0, localIndex);
        const end = start + value.length;
        const context = contextAround(text, start, end, config.contextRadius || 100);
        if (config.requireContext && !hasContext(context, config.requireContext)) {
          if (match[0].length === 0) regex.lastIndex += 1;
          continue;
        }
        if (config.rejectContext && hasContext(context, config.rejectContext)) {
          if (match[0].length === 0) regex.lastIndex += 1;
          continue;
        }
        if (config.validate && !config.validate(value, context, match)) {
          if (match[0].length === 0) regex.lastIndex += 1;
          continue;
        }
        const spanKey = `${start}:${end}`;
        if (!seenSpans.has(spanKey)) {
          seenSpans.add(spanKey);
          const severity = typeof config.severity === 'function' ? config.severity(match, context) : config.severity;
          const category = typeof config.category === 'function' ? config.category(match, context) : config.category;
          const confidence = typeof config.confidence === 'function' ? config.confidence(match, context) : config.confidence;
          const reason = typeof config.reason === 'function' ? config.reason(match, context) : config.reason;
          addFinding(findings, category, severity, confidence, reason, maskValue(value, category), value);
        }
        if (match[0].length === 0) regex.lastIndex += 1;
      }
    }

    apply(/-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----[\s\S]{20,12000}?-----END (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----/g, {
      category: 'private_key', severity: 'critical', confidence: 0.995,
      reason: 'PEM/OpenSSH private-key block with a real base64 body',
      validate: pemOk,
    });

    apply(/\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|mssql):\/\/[^\s"'<>/@]{1,128}:[^\s"'<>@]{4,256}@[^\s"'<>]{3,256}/gi, {
      category: 'database_credential', severity: 'critical', confidence: 0.99,
      reason: 'Database connection URI contains user information and a real-looking password',
      validate: dbUrlOk,
    });

    const vendorRules = [
      { re: /\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}\b/g, category: 'openai_or_secret_api_key', severity: 'critical', confidence: 0.94, reason: 'Secret API-key-shaped value detected', validate: (v) => secretLiteral(v, 'token') },
      { re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, category: 'github_token', severity: 'critical', confidence: 0.99, reason: 'GitHub personal or fine-grained token format detected' },
      { re: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g, category: 'slack_token', severity: 'critical', confidence: 0.98, reason: 'Slack token format detected' },
      { re: /\b\d{8,12}:[A-Za-z0-9_-]{30,}\b/g, category: 'telegram_bot_token', severity: 'critical', confidence: 0.99, reason: 'Telegram bot-token format detected' },
      { re: /\b(?:sk_live_|rk_live_)[A-Za-z0-9]{16,}\b/g, category: 'stripe_secret_key', severity: 'critical', confidence: 0.99, reason: 'Stripe secret/restricted-key format detected' },
      { re: /\bAIza[0-9A-Za-z_-]{35}\b/g, category: 'google_api_key', severity: 'high', confidence: 0.94, reason: 'Google / Gemini API-key format detected' },
      { re: /\bsb_secret_[A-Za-z0-9_-]{20,}\b/g, category: 'supabase_secret_key', severity: 'critical', confidence: 0.99, reason: 'Supabase secret-key format detected' },
    ];
    for (const rule of vendorRules) apply(rule.re, rule);

    apply(/\b([A-Z][A-Z0-9_]*(?:API_KEY|ACCESS_TOKEN|SECRET(?:_KEY)?|PASSWORD|PASSWD|PRIVATE_KEY|BOT_TOKEN|CLIENT_SECRET|AUTH_TOKEN|DATABASE_URL|DB_URL|CONNECTION_STRING|SERVICE_ROLE)[A-Z0-9_]*)\s*[:=]\s*["']?([^\s"'`,;\\]{8,})/gim, {
      group: 2,
      validate: (v, c, m) => {
        const name = m[1].toUpperCase();
        if (/DATABASE_URL|DB_URL|CONNECTION_STRING/.test(name)) return dbUrlOk(v);
        if (/PRIVATE_KEY/.test(name)) return /^(?:0x)?[A-Fa-f0-9]{64}$/.test(v) || secretLiteral(v, 'token');
        return secretLiteral(v, /PASSWORD|PASSWD/.test(name) ? 'password' : 'token');
      },
      category: (m) => {
        const key = m[1].toUpperCase();
        if (/PRIVATE_KEY/.test(key)) return 'private_key';
        if (/DATABASE_URL|DB_URL|CONNECTION_STRING/.test(key)) return 'database_credential';
        if (/SERVICE_ROLE/.test(key)) return 'service_role_credential';
        if (/BOT_TOKEN/.test(key)) return 'bot_token';
        if (/PASSWORD|PASSWD/.test(key)) return 'password';
        if (/API_KEY/.test(key)) return 'api_key';
        return 'access_credential';
      },
      severity: (m) => severityForEnvName(m[1]),
      confidence: 0.96,
      reason: (m) => `Credential-like environment variable ${m[1]} has a non-placeholder value`,
    });

    apply(/\bBearer\s+([A-Za-z0-9._~+/=-]{20,})/gi, {
      group: 1, category: 'bearer_token', severity: 'high', confidence: 0.91,
      reason: 'Bearer authorization credential detected',
      validate: (v) => secretLiteral(v, 'token'),
    });
    apply(/\b(eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,})\b/g, {
      category: 'jwt', severity: (m, c) => hasContext(c, ['service_role', 'authorization', 'bearer', 'access token', 'supabase']) ? 'critical' : 'review',
      confidence: (m, c) => hasContext(c, ['service_role', 'authorization', 'bearer', 'access token', 'supabase']) ? 0.94 : 0.76,
      reason: 'JWT-shaped value detected; token validity is not checked',
    });

    apply(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, {
      category: 'aws_access_key_id', severity: 'review', confidence: 0.88,
      reason: 'AWS access-key ID format detected; pair/validity not checked',
    });

    apply(/\b(?:api[_ -]?key|access[_ -]?token|client[_ -]?secret|secret[_ -]?key|bot[_ -]?token|password|passwd)\s*[:=]\s*["']?([A-Za-z0-9._~+/=-]{16,})/gi, {
      group: 1, category: 'generic_credential', severity: 'high', confidence: 0.84,
      reason: 'Credential value follows a secret/token/password label',
      rejectContext: ['your_api_key', 'replace_me'],
      validate: (v, c, m) => secretLiteral(v, /pass/i.test(m[0]) ? 'password' : 'token'),
    });

    apply(/\b(?:0x)?([A-Fa-f0-9]{64})\b/g, {
      group: 1, category: 'crypto_private_key', severity: 'critical', confidence: 0.9,
      reason: '64-character hexadecimal value appears in private-key context',
      validate: (v) => entropy(v) >= 2.8,
      requireContext: ['private key', 'private_key', 'privkey', 'secret key', 'wallet key'],
    });
    apply(/\b([5KL][1-9A-HJ-NP-Za-km-z]{49,51})\b/g, {
      category: 'crypto_private_key_wif', severity: 'critical', confidence: 0.9,
      reason: 'WIF-shaped value appears in wallet/private-key context',
      requireContext: ['private key', 'wallet', 'wif'],
    });
    apply(/\b(?:seed phrase|recovery phrase|secret recovery phrase|mnemonic(?: phrase)?)\s*[:=]?\s*((?:[a-z]{3,12}\s+){10,23}[a-z]{3,12})\b/gi, {
      group: 1, category: 'crypto_seed_phrase', severity: 'critical', confidence: 0.88,
      reason: '12–24-word recovery phrase candidate follows a wallet recovery label; BIP39 wordlist/checksum not validated',
      validate: (v) => [12, 15, 18, 21, 24].includes(v.trim().split(/\s+/).length),
    });

    apply(/\b(?:\d[ -]?){13,19}\b/g, {
      category: 'payment_card_number', severity: 'high', confidence: 0.9,
      reason: 'Payment-card-like number passes Luhn and appears in card/payment context',
      requireContext: ['card', 'visa', 'mastercard', 'credit', 'debit', 'cvv'],
      validate: (v) => luhnValid(v),
    });
    apply(/\b(?:cvv2?|cvc2?|ccv)\s*[:=]?\s*(\d{3,4})\b/gi, {
      group: 1, category: 'card_cvv', severity: 'high', confidence: 0.8,
      reason: 'Card security code follows a CVV/CVC label in card context',
      requireContext: ['card', 'visa', 'mastercard', 'credit', 'debit', 'amex', 'expir', 'exp'],
    });

    return [...findings.values()]
      .map(finalizeFinding)
      .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.confidence - a.confidence);
  }

  function collectContentText(value, depth = 0, seen = new Set()) {
    if (depth > 8 || value == null) return [];
    if (typeof value === 'string') return value ? [value] : [];
    if (typeof value !== 'object' || seen.has(value)) return [];
    seen.add(value);
    const out = [];
    if (Array.isArray(value)) {
      for (const item of value) out.push(...collectContentText(item, depth + 1, seen));
      return out;
    }
    const textKeys = ['parts', 'text', 'transcript', 'content', 'caption', 'alt_text', 'code', 'result', 'summary'];
    for (const key of textKeys) {
      if (Object.prototype.hasOwnProperty.call(value, key)) {
        out.push(...collectContentText(value[key], depth + 1, seen));
      }
    }
    return out;
  }

  function getConversationMessages(conversation) {
    const messages = [];
    if (conversation && conversation.mapping && typeof conversation.mapping === 'object') {
      for (const node of Object.values(conversation.mapping)) {
        if (node && node.message) messages.push(node.message);
      }
    } else if (conversation && Array.isArray(conversation.messages)) {
      messages.push(...conversation.messages);
    }
    return messages;
  }

  function safeTitle(value) {
    let title = String(value || 'Untitled conversation').replace(/[\r\n\t]+/g, ' ').trim().slice(0, 160);
    const masks = [
      /\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{12,}\b/gi,
      /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})\b/gi,
      /\b\d{8,12}:[A-Za-z0-9_-]{25,}\b/g,
      /\b(?:eyJ[A-Za-z0-9_-]{5,}\.){2}[A-Za-z0-9_.-]{5,}\b/g,
      /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s"'<>]+/gi,
      /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
      /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
      /\bAIza[0-9A-Za-z_-]{35}\b/g,
      /\b(?:sk_live_|rk_live_)[A-Za-z0-9]{16,}\b/g,
      /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g,
    ];
    for (const re of masks) title = title.replace(re, '[redacted]');
    return title || 'Untitled conversation';
  }

  function normalizeTimestamp(value) {
    if (value == null) return null;
    const n = Number(value);
    if (Number.isFinite(n) && n > 0) {
      const millis = n < 100000000000 ? n * 1000 : n;
      const d = new Date(millis);
      return Number.isNaN(d.getTime()) ? null : d.toISOString();
    }
    const d = new Date(String(value));
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }

  function scanConversation(conversation, fallbackIndex = 0) {
    const allFindings = new Map();
    const messages = getConversationMessages(conversation);
    let scannedMessages = 0;
    const title = String(conversation?.title || '');
    const sources = [title, ...messages.flatMap((message) => collectContentText(message?.content))];
    for (const text of sources) {
      if (!text) continue;
      scannedMessages += 1;
      for (const finding of scanText(text)) {
        const current = allFindings.get(finding.category) || { ...finding, count: 0, reasons: new Set(), samples: new Map() };
        current.count += finding.count;
        if (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[current.severity]) current.severity = finding.severity;
        current.confidence = Math.max(current.confidence, finding.confidence);
        for (const reason of finding.reasons) current.reasons.add(reason);
        for (const s of finding.samples) {
          const key = s.raw || s.masked;
          if (current.samples.size < MAX_SAMPLES && !current.samples.has(key)) current.samples.set(key, s);
        }
        allFindings.set(finding.category, current);
      }
    }
    const findings = [...allFindings.values()].map(finalizeFinding)
      .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.confidence - a.confidence);
    const maxSeverity = findings.reduce((max, f) => SEVERITY_RANK[f.severity] > SEVERITY_RANK[max] ? f.severity : max, 'info');
    const hasCredential = findings.some((f) => ['critical', 'high'].includes(f.severity));
    return {
      id: String(conversation?.id || conversation?.conversation_id || `unknown-${fallbackIndex + 1}`),
      title: scanText(title).length ? '[Sensitive title hidden]' : safeTitle(title),
      createdAt: normalizeTimestamp(conversation?.create_time || conversation?.created_at),
      updatedAt: normalizeTimestamp(conversation?.update_time || conversation?.updated_at),
      messageCount: messages.length,
      scannedTextUnits: scannedMessages,
      maxSeverity: findings.length ? maxSeverity : null,
      recommendedAction: hasCredential ? 'Rotate/revoke exposed credentials, then review chat deletion' : (findings.length ? 'Review manually' : 'No finding'),
      findings,
    };
  }

  root.ChatGPTSmartClearCore = { scanText, scanConversation, safeTitle, maskValue, luhnValid };
})(typeof globalThis !== 'undefined' ? globalThis : window);

/* ============================ LIBRARY helpers ============================= */
(function (root) {
  'use strict';
  const TEMP_NAME_RE = /(?:\.tmp|\.temp|\.part|\.bak|~\$)$/i;
  const LARGE_FILE_BYTES = 100 * 1024 * 1024;

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return '—';
    if (bytes === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let value = bytes;
    let index = 0;
    while (value >= 1024 && index < units.length - 1) { value /= 1024; index += 1; }
    return `${value >= 10 || index === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[index]}`;
  }

  function fileType(name, mime = '') {
    const ext = String(name || '').toLowerCase().match(/\.([a-z0-9]{1,12})$/)?.[1] || '';
    const groups = {
      image: ['jpg','jpeg','png','gif','webp','heic','heif','bmp','tif','tiff','svg','avif','ico'],
      document: ['pdf','doc','docx','odt','rtf','txt','md','pages','tex'],
      spreadsheet: ['xls','xlsx','xlsm','csv','ods','numbers','tsv'],
      presentation: ['ppt','pptx','odp','key'],
      archive: ['zip','rar','7z','tar','gz','tgz','bz2','xz'],
      media: ['mp3','wav','m4a','aac','flac','ogg','mp4','mov','mkv','webm','avi','m4v'],
      code: ['js','mjs','cjs','ts','tsx','jsx','py','ps1','psm1','bat','cmd','sh','sql','json','yaml','yml','toml','ini','env','xml','html','css','kt','java','cs','go','rs']
    };
    for (const [type, extensions] of Object.entries(groups)) if (extensions.includes(ext)) return type;
    const m = String(mime || '').toLowerCase();
    if (m.startsWith('image/')) return 'image';
    if (m.startsWith('video/') || m.startsWith('audio/')) return 'media';
    if (m.includes('pdf') || m.includes('word') || m.startsWith('text/')) return 'document';
    if (m.includes('spreadsheet') || m.includes('excel')) return 'spreadsheet';
    if (m.includes('presentation') || m.includes('powerpoint')) return 'presentation';
    if (m.includes('zip') || m.includes('archive')) return 'archive';
    return ext ? 'other' : 'unknown';
  }

  function enrichInventory(items) {
    const list = items.map((item) => ({ ...item, recommendations: [] }));
    const groups = new Map();
    for (const item of list) {
      const signature = `${item.name.trim().toLowerCase()}|${item.size == null ? 'unknown' : item.size}`;
      if (!groups.has(signature)) groups.set(signature, []);
      groups.get(signature).push(item);
    }
    let duplicateGroups = 0;
    for (const group of groups.values()) {
      if (group.length < 2) continue;
      duplicateGroups += 1;
      const groupId = `name-size-${duplicateGroups}`;
      for (const item of group) {
        item.duplicateGroup = groupId;
        item.recommendations.push({ code: 'possible_duplicate', severity: 'review', confidence: 0.65, label: 'Possible duplicate', reason: 'Same filename and reported size; content/hash has not been compared.' });
      }
    }
    for (const item of list) {
      if (TEMP_NAME_RE.test(item.name)) {
        item.recommendations.push({ code: 'temporary_name', severity: 'high', confidence: 0.9, label: 'Temporary-file naming', reason: 'Filename ends with a temporary/backup suffix.' });
      }
      if (item.size != null && item.size >= LARGE_FILE_BYTES) {
        item.recommendations.push({ code: 'large_file', severity: 'review', confidence: 0.95, label: 'Large file', reason: `File is ${formatBytes(item.size)}. Size alone is not evidence that it is disposable.` });
      }
    }
    const knownBytes = list.reduce((sum, item) => sum + (Number.isFinite(item.size) ? item.size : 0), 0);
    return {
      generatedAt: new Date().toISOString(),
      items: list,
      summary: {
        totalFiles: list.length,
        knownBytes,
        missingSize: list.filter((item) => item.size == null).length,
        duplicateGroups,
        duplicateCandidateItems: list.filter((item) => item.duplicateGroup).length,
        tempCandidates: list.filter((item) => item.recommendations.some((r) => r.code === 'temporary_name')).length,
        largeFiles: list.filter((item) => item.recommendations.some((r) => r.code === 'large_file')).length,
        sourceClassified: 0,
      }
    };
  }

  root.ChatGPTSmartClearLibrary = { formatBytes, fileType, enrichInventory };
})(typeof globalThis !== 'undefined' ? globalThis : window);

/* ============================ ENGINE: API sync ============================ */
(function (root) {
  'use strict';
  if (root.__SMART_CLEAR_ENGINE_V4__) return;
  root.__SMART_CLEAR_ENGINE_V4__ = true;

  const DB_NAME = 'chatgpt-smart-clear-local';
  const DB_VERSION = 1;
  const STORE = 'records';
  const SCAN_VERSION = 3; // v3 = strict secret validation, no email/bank/phone/wallet categories
  const FILE_STATE_KEY = 'meta:file-state';
  const FILE_SOURCE_KEY = 'meta:file-source';
  const CHAT_STATE_KEY = 'meta:chat-state';
  const CHAT_SOURCE_KEY = 'meta:chat-source';
  const FILE_PREFIX = 'file:';
  const CHAT_PREFIX = 'chat:';
  const LIB_RE = /\/backend-api\/files\/library(?:\/files|\/nodes)?(?:[/?]|$)/i;
  const CHAT_LIST_RE = /\/backend-api\/conversations(?:[/?]|$)/i;
  const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const nativeFetch = root.fetch.bind(root);
  let dbPromise;
  let fileRunner = null;
  let chatRunner = null;
  let deleting = false;
  let deletingFiles = false;
  const urlHints = new Map(); // item id -> { downloadUrl, thumbnailUrl }  (signed URLs: memory only, never persisted)
  function stripHints(file) {
    if (file.downloadUrl || file.thumbnailUrl || file.diag) urlHints.set(file.id, { downloadUrl: file.downloadUrl || null, thumbnailUrl: file.thumbnailUrl || null, diag: file.diag || null });
    const { downloadUrl, thumbnailUrl, diag, ...rest } = file;
    return rest;
  }
  let fileStop = false;
  let chatStop = false;
  let capturedFileSource = null;
  let capturedChatSource = null;

  function emit(kind, detail) {
    try { root.dispatchEvent(new CustomEvent(`smartclear:${kind}`, { detail })); } catch {}
  }

  function openDb() {
    if (dbPromise) return dbPromise;
    dbPromise = new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, { keyPath: 'key' });
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error('IndexedDB open failed'));
      req.onblocked = () => reject(new Error('IndexedDB upgrade blocked by another tab'));
    });
    return dbPromise;
  }

  async function dbGet(key) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readonly');
      const req = tx.objectStore(STORE).get(key);
      req.onsuccess = () => resolve(req.result?.value ?? null);
      req.onerror = () => reject(req.error);
    });
  }

  async function dbPut(key, value) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      tx.objectStore(STORE).put({ key, value });
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error('IndexedDB transaction aborted'));
    });
  }

  async function dbDelete(key) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      tx.objectStore(STORE).delete(key);
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error('IndexedDB transaction aborted'));
    });
  }

  async function dbBulkPut(entries) {
    if (!entries.length) return;
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      const store = tx.objectStore(STORE);
      for (const [key, value] of entries) store.put({ key, value });
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error || new Error('IndexedDB transaction aborted'));
    });
  }

  async function dbPrefix(prefix) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readonly');
      const req = tx.objectStore(STORE).openCursor();
      const rows = [];
      req.onsuccess = () => {
        const cursor = req.result;
        if (!cursor) return resolve(rows);
        if (String(cursor.key).startsWith(prefix)) rows.push(cursor.value.value);
        cursor.continue();
      };
      req.onerror = () => reject(req.error);
    });
  }

  function safeRequestSource(url, method, body) {
    const cleanUrl = new URL(url, location.href);
    const paging = ['cursor','after','page_cursor','pageCursor','next_cursor','nextCursor','continuation_token','continuationToken','offset','page'];
    for (const k of paging) cleanUrl.searchParams.delete(k);
    for (const k of [...cleanUrl.searchParams.keys()]) {
      if (/authorization|cookie|token|secret|password|api.?key|query|search|content|message|session/i.test(k)) cleanUrl.searchParams.delete(k);
    }
    let cleanBody = null;
    if (method === 'POST' && typeof body === 'string' && body.length < 20000) {
      try {
        const parsed = JSON.parse(body);
        const strip = (obj, depth = 0) => {
          if (!obj || typeof obj !== 'object' || depth > 8) return;
          for (const key of Object.keys(obj)) {
            if (/authorization|cookie|token|secret|password|api.?key|query|search|content|message|session/i.test(key)) { delete obj[key]; continue; }
            if (/^(cursor|after|page_cursor|pageCursor|next_cursor|nextCursor|continuation_token|continuationToken)$/i.test(key)) obj[key] = null;
            else if (/^(offset)$/i.test(key)) obj[key] = 0;
            else if (/^(page)$/i.test(key)) obj[key] = 1;
            else if (typeof obj[key] === 'string' && obj[key].length > 120) { delete obj[key]; }
            else strip(obj[key], depth + 1);
          }
        };
        strip(parsed);
        cleanBody = JSON.stringify(parsed);
      } catch { cleanBody = null; }
    }
    return { url: cleanUrl.href, method, body: cleanBody };
  }

  async function requestBody(input, init) {
    if (init && typeof init.body === 'string') return init.body;
    if (input instanceof Request && input.method.toUpperCase() === 'POST') {
      try { return await input.clone().text(); } catch {}
    }
    return null;
  }

  function deepFind(node, names, depth = 0, seen = new Set()) {
    if (!node || typeof node !== 'object' || depth > 9 || seen.has(node)) return undefined;
    seen.add(node);
    if (!Array.isArray(node)) {
      for (const [key, value] of Object.entries(node)) {
        if (names.includes(key.toLowerCase()) && value !== undefined && value !== null && value !== '') return value;
      }
    }
    for (const value of Object.values(node)) {
      if (value && typeof value === 'object') {
        const found = deepFind(value, names, depth + 1, seen);
        if (found !== undefined) return found;
      }
    }
    return undefined;
  }

  function deepScalarText(node, depth = 0, out = [], seen = new Set()) {
    if (!node || typeof node !== 'object' || depth > 10 || seen.has(node)) return out;
    seen.add(node);
    if (!Array.isArray(node)) {
      for (const [key, value] of Object.entries(node)) {
        if (typeof value === 'string' && /(source|origin|provenance|upload.?method|attachment.?type|creation.?method|input.?type)/i.test(key)) {
          out.push(value.slice(0, 120));
        }
      }
    }
    for (const value of Object.values(node)) if (value && typeof value === 'object') deepScalarText(value, depth + 1, out, seen);
    return out;
  }

  function hasClipboardFlag(node, depth = 0, seen = new Set()) {
    if (!node || typeof node !== 'object' || depth > 10 || seen.has(node)) return false;
    seen.add(node);
    for (const [key, value] of Object.entries(node)) {
      if (/(clipboard|pasted|paste_source)/i.test(key) && (value === true || value === 1 || /clipboard|paste/i.test(String(value)))) return true;
      if (value && typeof value === 'object' && hasClipboardFlag(value, depth + 1, seen)) return true;
    }
    return false;
  }

  function classifySource(node, name = '') {
    const markers = deepScalarText(node).join(' ').toLowerCase();
    const combined = `${markers} ${name}`.toLowerCase();
    const genericName = /^(?:image(?:\s*\(\d+\))?|screenshot(?:\s*\(\d+\))?|pasted[_ -]?image|clipboard(?:[_ -]?image)?)\.(?:png|jpe?g|webp|gif|heic)$/i;
    if (hasClipboardFlag(node) || /clipboard|paste(?:d)?(?:_image|_file)?|paste from clipboard/.test(combined)) return 'clipboard';
    if (/dall.?e|image.?gen|generated|assistant.?created|generated.?by.?ai/.test(combined)) return 'generated';
    if (/upload|user.?provided|user.?uploaded|attachment/.test(combined)) {
      if (genericName.test(name.trim())) return 'clipboard_candidate';
      return 'uploaded';
    }
    if (genericName.test(name.trim())) return 'clipboard_candidate';
    return 'unknown';
  }

  // Find every URL-looking string in a metadata node, classify by key name. Used only in memory.
  function collectUrlFields(node) {
    const found = [];
    const seen = new Set();
    const walk = (obj, path, depth) => {
      if (!obj || typeof obj !== 'object' || depth > 4 || seen.has(obj)) return;
      seen.add(obj);
      for (const [key, value] of Object.entries(obj)) {
        const here = path ? `${path}.${key}` : key;
        if (typeof value === 'string' && /^(https?:\/\/|\/backend-api\/|\/files\/)/i.test(value)) found.push({ path: here, key, value });
        else if (value && typeof value === 'object') walk(value, here, depth + 1);
      }
    };
    walk(node, '', 0);
    const thumb = found.find((f) => /thumb|preview|small|poster|image|img/i.test(f.key));
    const download = found.find((f) => f !== thumb && /download|file_?url|^url$|src|link|content|signed/i.test(f.key)) || found.find((f) => f !== thumb);
    const clean = (u) => { try { const x = new URL(u, location.href); return `${x.origin === location.origin ? '' : x.host}${x.pathname.replace(/[A-Za-z0-9_-]{20,}/g, '…')}`; } catch { return '?'; } };
    return {
      thumbnail: thumb ? thumb.value : null,
      download: download ? download.value : null,
      diag: { keys: Object.keys(node).slice(0, 40), urlFields: found.slice(0, 8).map((f) => `${f.path} → ${clean(f.value)}`) },
    };
  }

  function fileCandidates(json) {
    const out = new Map();
    const seen = new Set();
    const walk = (node, depth = 0) => {
      if (!node || typeof node !== 'object' || depth > 11 || seen.has(node)) return;
      seen.add(node);
      if (!Array.isArray(node)) {
        const idRaw = deepFind(node, ['library_file_id','libraryfileid','file_id','fileid','id']);
        const nameRaw = deepFind(node, ['file_name','filename','name','original_name','originalname','display_name','displayname','title']);
        const id = typeof idRaw === 'string' ? idRaw : '';
        const name = typeof nameRaw === 'string' ? nameRaw.trim() : '';
        if (id && name && name.length < 320 && /\.[a-z0-9]{1,12}$/i.test(name)) {
          const libraryIdRaw = deepFind(node, ['library_file_id','libraryfileid']);
          const fileIdRaw = deepFind(node, ['file_id','fileid']);
          const sizeRaw = deepFind(node, ['size','bytes','byte_size','bytesize','size_bytes','sizebytes','file_size','filesize','file_size_bytes','filesizebytes','content_length','contentlength']);
          const mimeRaw = deepFind(node, ['mime_type','mimetype','content_type','contenttype','media_type']);
          const createdRaw = deepFind(node, ['created_at','createdat','created','creation_time','creationtime','upload_time','uploadtime','uploaded_at','uploadedat','timestamp']);
          const updatedRaw = deepFind(node, ['updated_at','updatedat','modified_at','modifiedat','last_modified','lastmodified']);
          const urlInfo = collectUrlFields(node);
          const sizeNum = Number(sizeRaw);
          const idKey = String(libraryIdRaw || fileIdRaw || id);
          const source = classifySource(node, name);
          const item = {
            id: idKey,
            libraryFileId: typeof libraryIdRaw === 'string' ? libraryIdRaw : '',
            fileId: typeof fileIdRaw === 'string' ? fileIdRaw : (/^file[_-]/i.test(id) ? id : ''),
            name,
            size: Number.isFinite(sizeNum) && sizeNum >= 0 ? sizeNum : null,
            mime: typeof mimeRaw === 'string' ? mimeRaw : '',
            created: createdRaw || null,
            updated: updatedRaw || null,
            type: root.ChatGPTSmartClearLibrary?.fileType?.(name, typeof mimeRaw === 'string' ? mimeRaw : '') || 'unknown',
            source,
            downloadUrl: urlInfo.download,
            thumbnailUrl: urlInfo.thumbnail,
            diag: urlInfo.diag,
            sourceEvidence: source === 'clipboard' ? 'Explicit clipboard/paste marker in Library metadata or filename' : source === 'clipboard_candidate' ? 'Generic pasted-image/screenshot filename pattern; heuristic only' : '',
            recommendations: [],
          };
          if (!out.has(idKey)) out.set(idKey, item);
          else {
            const prev = out.get(idKey);
            out.set(idKey, { ...prev, ...Object.fromEntries(Object.entries(item).filter(([,v]) => v !== null && v !== '' && v !== 'unknown')) });
          }
        }
      }
      for (const value of Object.values(node)) if (value && typeof value === 'object') walk(value, depth + 1);
    };
    walk(json);
    return [...out.values()];
  }

  function paginationInfo(json, url, body) {
    const hasMoreRaw = deepFind(json, ['has_more','hasmore','has_next','hasnext']);
    let nextCursor = deepFind(json, ['next_cursor','nextcursor','next_page_cursor','nextpagecursor','continuation_token','continuationtoken','next_token','nexttoken']);
    if (nextCursor == null) {
      const responseCursor = deepFind(json, ['cursor']);
      let requestCursor = null;
      try { requestCursor = new URL(url, location.href).searchParams.get('cursor'); } catch {}
      if (responseCursor != null && String(responseCursor) !== String(requestCursor || '')) nextCursor = responseCursor;
    }
    const nextUrl = deepFind(json, ['next_url','nexturl','next_page_url','nextpageurl']);
    let offset = deepFind(json, ['next_offset','nextoffset']);
    let limit = deepFind(json, ['limit','page_size','pagesize','per_page','perpage']);
    const total = deepFind(json, ['total','total_count','totalcount']);
    try {
      const u = new URL(url, location.href);
      if (offset == null && u.searchParams.has('offset')) offset = Number(u.searchParams.get('offset'));
      if (limit == null) limit = u.searchParams.get('limit') || u.searchParams.get('page_size');
    } catch {}
    if (body) {
      try {
        const parsed = JSON.parse(body);
        if (offset == null) offset = deepFind(parsed, ['offset']);
        if (limit == null) limit = deepFind(parsed, ['limit','page_size','pagesize']);
      } catch {}
    }
    const numericOffset = Number(offset);
    const numericLimit = Number(limit);
    const numericTotal = Number(total);
    return {
      hasMore: typeof hasMoreRaw === 'boolean' ? hasMoreRaw : undefined,
      nextCursor: nextCursor == null ? null : String(nextCursor),
      nextUrl: typeof nextUrl === 'string' ? nextUrl : null,
      offset: Number.isFinite(numericOffset) ? numericOffset : null,
      limit: Number.isFinite(numericLimit) && numericLimit > 0 ? numericLimit : null,
      total: Number.isFinite(numericTotal) && numericTotal >= 0 ? numericTotal : null,
    };
  }

  function nextPage(source, page, count) {
    if (page.hasMore === false) return null;
    if (page.nextUrl) {
      try {
        const resolved = new URL(page.nextUrl, location.href);
        if (resolved.origin === location.origin) return { ...source, url: resolved.href };
      } catch {}
    }
    const currentUrl = new URL(source.url, location.href);
    if (page.nextCursor) {
      if (source.method === 'POST') {
        let parsed = {};
        try { parsed = JSON.parse(source.body || '{}'); } catch {}
        const setCursor = (obj, depth = 0) => {
          if (!obj || typeof obj !== 'object' || depth > 8) return false;
          for (const key of Object.keys(obj)) {
            if (/^(cursor|after|page_cursor|pageCursor|next_cursor|nextCursor|continuation_token|continuationToken)$/i.test(key)) { obj[key] = page.nextCursor; return true; }
            if (obj[key] && typeof obj[key] === 'object' && setCursor(obj[key], depth + 1)) return true;
          }
          return false;
        };
        if (setCursor(parsed) || (parsed.cursor = page.nextCursor)) return { ...source, body: JSON.stringify(parsed) };
      }
      if (page.nextCursor !== currentUrl.searchParams.get('cursor')) {
        const key = ['cursor','after','page_cursor','next_cursor'].find((k) => currentUrl.searchParams.has(k)) || 'cursor';
        currentUrl.searchParams.set(key, page.nextCursor);
        return { ...source, url: currentUrl.href };
      }
    }
    const limit = page.limit || count || 50;
    if (source.method === 'GET') {
      const hasOffset = currentUrl.searchParams.has('offset') || page.offset !== null || page.hasMore === true || page.total !== null;
      if (!hasOffset) return null;
      const current = page.offset !== null ? page.offset : Number(currentUrl.searchParams.get('offset') || 0);
      currentUrl.searchParams.set('offset', String(current + Math.max(1, count || limit)));
      if (!currentUrl.searchParams.has('limit')) currentUrl.searchParams.set('limit', String(limit));
      return { ...source, url: currentUrl.href };
    }
    if (source.method === 'POST') {
      let parsed = {};
      try { parsed = JSON.parse(source.body || '{}'); } catch {}
      const current = page.offset !== null ? page.offset : Number(deepFind(parsed, ['offset']) || 0);
      const hasOffset = page.offset !== null || page.hasMore === true || page.total !== null;
      if (!hasOffset) return null;
      const put = (obj, key, val) => {
        if (!obj || typeof obj !== 'object') return false;
        if (Object.prototype.hasOwnProperty.call(obj, key)) { obj[key] = val; return true; }
        for (const child of Object.values(obj)) if (child && typeof child === 'object' && put(child, key, val)) return true;
        return false;
      };
      if (!put(parsed, 'offset', current + Math.max(1, count || limit))) parsed.offset = current + Math.max(1, count || limit);
      if (!deepFind(parsed, ['limit','page_size','pagesize'])) parsed.limit = limit;
      return { ...source, body: JSON.stringify(parsed) };
    }
    return null;
  }

  // ---------------------------------------------------------------------------------------------
  // Polite network layer. ChatGPT's rate limit is per ACCOUNT, so anything this script sends can make the
  // real ChatGPT UI fail ("rate limited"). Rules: never run by itself, one request at a time with a
  // minimum gap, session token cached, and on HTTP 429 stop everything until a cooldown has passed.
  // ---------------------------------------------------------------------------------------------
  const NET = {
    gap: Number(root.__SMARTCLEAR_GAP_MS) > 0 ? Number(root.__SMARTCLEAR_GAP_MS) : 1500,
    baseGap: 0,
    cooldownBase: Number(root.__SMARTCLEAR_COOLDOWN_MS) > 0 ? Number(root.__SMARTCLEAR_COOLDOWN_MS) : 30000,
    lastAt: 0,
    cooldownUntil: 0,
    strikes: 0,
  };
  NET.baseGap = NET.gap;
  let netChain = Promise.resolve();
  let sessionCache = null;

  // ---- Plan detection: read it from the session ChatGPT already uses, else from the account endpoint. Cached 24 h.
  const PLAN_KEY = 'meta:plan';
  let planMemo = null;
  function normalizePlan(raw) {
    const t = String(raw || '').toLowerCase().replace(/[^a-z]/g, '');
    if (!t) return null;
    if (t.includes('enterprise') || t.includes('edu')) return 'ent';
    if (t.includes('pro')) return 'pro';
    if (t.includes('team') || t.includes('business') || t.includes('plus')) return 'plus';
    if (/^go|chatgptgo/.test(t)) return 'go';
    if (t.includes('free')) return 'free';
    return null;
  }
  function notePlan(raw) {
    const plan = normalizePlan(raw);
    if (plan) { planMemo = { plan, at: Date.now() }; dbPut(PLAN_KEY, planMemo).catch(() => {}); }
  }
  // deep=false (page load): only the session lookup, no /backend-api request. deep=true (user clicked Sync): may also ask the account endpoint, at most once per hour.
  let planDeepTried = 0;
  async function detectPlan({ deep = false } = {}) {
    if (!planMemo) planMemo = await dbGet(PLAN_KEY).catch(() => null);
    if (planMemo && Date.now() - planMemo.at < 86400000) return planMemo.plan;
    if (NET.cooldownUntil > Date.now()) return planMemo?.plan || null;
    await freshHeaders('application/json', true);
    if (planMemo && Date.now() - planMemo.at < 60000) return planMemo.plan;
    if (!deep || Date.now() - planDeepTried < 3600000) return planMemo?.plan || null;
    planDeepTried = Date.now();
    try {
      const r = await apiFetch('/backend-api/accounts/check/v4-2023-04-27');
      if (r.ok) notePlan(deepFind(await r.json(), ['plan_type', 'plantype', 'subscription_plan', 'subscriptionplan']));
    } catch {}
    return planMemo?.plan || null;
  }

  function rateError(ms) {
    const error = new Error(`ChatGPT is rate limiting requests (429). Wait about ${Math.ceil(ms / 1000)} seconds and try again.`);
    error.rateLimited = true;
    error.retryAfterMs = ms;
    return error;
  }

  async function freshHeaders(accept = 'application/json', force = false) {
    if (!force && sessionCache && Date.now() - sessionCache.at < 240000) {
      const cached = new Headers(sessionCache.headers);
      cached.set('accept', accept);
      return cached;
    }
    const headers = new Headers({ accept });
    try {
      const response = await nativeFetch('/api/auth/session', { credentials: 'include', cache: 'no-store', headers: { accept: 'application/json' } });
      if (response.ok) {
        const session = await response.json();
        notePlan(deepFind(session?.account || session, ['plan_type', 'plantype', 'subscription_plan', 'subscriptionplan']));
        const token = session?.accessToken || session?.access_token;
        if (token) headers.set('authorization', `Bearer ${token}`);
        const accountId = session?.account?.id || session?.account_id || session?.active_account_id;
        if (accountId) headers.set('chatgpt-account-id', String(accountId));
        if (token) sessionCache = { at: Date.now(), headers: new Headers(headers) };
      }
    } catch {}
    return headers;
  }

  // Serialises request STARTS: honours the cooldown and the minimum gap between any two requests.
  function waitTurn() {
    const turn = netChain.then(async () => {
      const left = NET.cooldownUntil - Date.now();
      if (left > 0) throw rateError(left);
      const wait = NET.lastAt + NET.gap - Date.now();
      if (wait > 0) await delay(wait);
      NET.lastAt = Date.now();
    });
    netChain = turn.catch(() => {});
    return turn;
  }

  async function apiFetch(url, { method = 'GET', accept = 'application/json', body = null } = {}) {
    for (let authTry = 0; authTry < 2; authTry += 1) {
      await waitTurn();
      const headers = await freshHeaders(accept, authTry > 0);
      if (body) headers.set('content-type', 'application/json');
      const response = await nativeFetch(url, { method, credentials: 'include', headers, body: body || undefined, cache: 'no-store' });
      if (response.status === 429) {
        NET.strikes += 1;
        const retryAfter = Number(response.headers.get('retry-after'));
        const wait = Math.min(15 * 60 * 1000, Math.max(retryAfter > 0 ? retryAfter * 1000 : 0, NET.cooldownBase * 2 ** Math.min(NET.strikes - 1, 5)));
        NET.cooldownUntil = Date.now() + wait;
        NET.gap = Math.min(8000, NET.gap * 2);
        dbPut('meta:net-cooldown', { until: NET.cooldownUntil }).catch(() => {});
        throw rateError(wait);
      }
      if ([401, 403].includes(response.status) && authTry === 0) { sessionCache = null; continue; }
      if (response.ok) { NET.strikes = 0; NET.gap = Math.max(NET.baseGap, Math.round(NET.gap * 0.9)); }
      return response;
    }
    throw new Error('Request failed after re-authentication.');
  }

  function getNetStatus() { return { cooldownUntil: NET.cooldownUntil, gapMs: NET.gap, strikes: NET.strikes }; }

  async function fetchPage(source) {
    const target = new URL(source.url, location.href);
    if (target.origin !== location.origin || !(LIB_RE.test(target.pathname) || CHAT_LIST_RE.test(target.pathname))) {
      throw new Error('Refused to fetch a non-ChatGPT or unexpected endpoint.');
    }
    const response = await apiFetch(source.url, { method: source.method, body: source.method === 'POST' ? source.body : null });
    if (!response.ok) throw new Error(`ChatGPT API HTTP ${response.status}`);
    return response.json();
  }

  async function makeReport() {
    const raw = await dbPrefix(FILE_PREFIX);
    const enriched = root.ChatGPTSmartClearLibrary.enrichInventory(raw);
    const byId = new Map(raw.map((x) => [x.id, x]));
    let clipboardCount = 0;
    for (const item of enriched.items) {
      const original = byId.get(item.id);
      const hint = urlHints.get(item.id);
      if (hint) Object.assign(item, hint);
      item.source = original?.source || 'unknown';
      item.sourceEvidence = original?.sourceEvidence || '';
      if (item.source === 'clipboard' || item.source === 'clipboard_candidate') {
        clipboardCount++;
        const explicit = item.source === 'clipboard';
        item.recommendations.unshift({
          code: 'clipboard_paste', severity: explicit ? 'high' : 'review', confidence: explicit ? 0.98 : 0.62,
          label: explicit ? 'Clipboard / paste · metadata confirmed' : 'Likely pasted image · filename heuristic',
          reason: explicit ? 'Library metadata explicitly identifies clipboard/paste provenance.' : 'Generic image/screenshot filename resembles a clipboard paste. Heuristic only.'
        });
      }
    }
    enriched.summary.clipboardCandidates = clipboardCount;
    enriched.summary.clipboardConfirmed = enriched.items.filter((x) => x.source === 'clipboard').length;
    enriched.summary.clipboardHeuristic = enriched.items.filter((x) => x.source === 'clipboard_candidate').length;
    enriched.summary.sourceClassified = enriched.items.filter((x) => x.source !== 'unknown').length;
    return enriched;
  }

  // Messages saved by older (Vietnamese) versions must never reach the English UI.
  const VI_RE = /[\u00c0-\u00ff\u0100-\u01b0\u1ea0-\u1ef9]/;
  const STALE_TEXT = { paused: 'Paused. Progress saved.', complete: 'Complete.', error: 'Interrupted. Checkpoint kept.', partial: 'Partially complete.' };
  function cleanState(st) {
    if (!st) return st;
    const out = { ...st };
    if (VI_RE.test(String(out.message || ''))) { if (STALE_TEXT[out.status]) out.message = STALE_TEXT[out.status]; else delete out.message; }
    if (VI_RE.test(String(out.error || ''))) out.error = 'Previous run failed.';
    return out;
  }
  async function getFileState() { return cleanState(await dbGet(FILE_STATE_KEY)) || { status: 'idle', pages: 0, found: 0 }; }
  async function setFileState(state) { await dbPut(FILE_STATE_KEY, state); emit('file-progress', state); }

  function isLibraryRequest(url) {
    try { const u = new URL(url, location.href); return u.origin === location.origin && LIB_RE.test(u.pathname); } catch { return false; }
  }
  function isChatListRequest(url) {
    try { const u = new URL(url, location.href); return u.origin === location.origin && CHAT_LIST_RE.test(u.pathname); } catch { return false; }
  }

  async function runFileScan(source, firstJson = null, resumeState = null) {
    if (fileRunner) return fileRunner;
    fileStop = false;
    fileRunner = (async () => {
      let current = resumeState?.next || source;
      let pages = Number(resumeState?.pages) || 0;
      let found = Number(resumeState?.found) || 0;
      let first = firstJson;
      let total = null;
      let unknownPagination = false;
      const seenRequestKeys = new Set();
      await dbPut(FILE_SOURCE_KEY, source);
      await setFileState({ status: 'running', pages, found, startedAt: resumeState?.startedAt || new Date().toISOString(), next: current, source, message: 'Starting Library sync…' });

      try {
        while (!fileStop && pages < 2500) {
          const requestKey = `${current.method}|${current.url}|${current.body || ''}`;
          if (seenRequestKeys.has(requestKey)) throw new Error('Pagination loop detected; stopped safely.');
          seenRequestKeys.add(requestKey);
          const json = first || await fetchPage(current);
          first = null;
          const files = fileCandidates(json);
          if (!files.length && pages === 0) throw new Error('Library endpoint returned no recognizable file records.');
          await dbBulkPut(files.map((file) => [`${FILE_PREFIX}${file.id}`, stripHints(file)]));
          found = (await dbPrefix(FILE_PREFIX)).length;
          pages++;
          const page = paginationInfo(json, current.url, current.body);
          total = page.total ?? total;
          const next = nextPage(current, page, files.length);
          const canContinue = Boolean(next) && (page.hasMore !== false) && files.length > 0;
          unknownPagination = page.hasMore === true && !next;
          const ended = page.hasMore === false || (page.total !== null && found >= page.total) || (page.hasMore === undefined && page.total === null && page.limit !== null && files.length < page.limit);
          const state = {
            status: fileStop ? 'paused' : canContinue ? 'running' : (ended ? 'complete' : 'partial'),
            pages, found, total, source,
            next: canContinue ? next : null,
            startedAt: resumeState?.startedAt || new Date().toISOString(),
            updatedAt: new Date().toISOString(),
            completedAt: (!canContinue && !fileStop && ended) ? new Date().toISOString() : (resumeState?.completedAt || null),
            coverage: unknownPagination ? 'incomplete-pagination-unknown' : canContinue ? 'in-progress' : (page.hasMore === false ? 'api-confirmed-end' : page.total !== null && found >= page.total ? 'total-confirmed' : page.limit !== null && files.length < page.limit ? 'inferred-short-final-page' : 'unknown-end-boundary'),
            message: fileStop ? 'Paused.' : canContinue ? `Indexed ${found.toLocaleString('en-US')} files · page ${pages}.` : 'Reached the end of the Library list.'
          };
          await setFileState(state);
          if (!canContinue || fileStop) break;
          current = next;
          await delay(180);
        }
        if (pages >= 2500) throw new Error('Safety limit reached (2,500 pages).');
        const finalState = await getFileState();
        if (fileStop) {
          await setFileState({ ...finalState, status: 'paused', next: current, updatedAt: new Date().toISOString(), message: 'Paused. Progress saved.' });
        } else if (finalState.status === 'running') {
          await setFileState({ ...finalState, status: 'complete', next: null, completedAt: new Date().toISOString(), message: 'Library sync complete.' });
        }
        const report = await makeReport();
        emit('file-report', { report, state: await getFileState() });
        return report;
      } catch (error) {
        const old = await getFileState();
        if (error.rateLimited) {
          await setFileState({ ...old, status: 'paused', next: current, error: null, updatedAt: new Date().toISOString(), message: `${error.message} Stopped to protect your account; progress saved.` });
          const report = await makeReport();
          emit('file-report', { report, state: await getFileState() });
          return report;
        }
        await setFileState({ ...old, status: 'error', error: String(error?.message || error), updatedAt: new Date().toISOString(), message: `Interrupted: ${String(error?.message || error)}. Checkpoint kept.` });
        throw error;
      } finally {
        fileRunner = null;
      }
    })();
    return fileRunner;
  }

  async function startFileSync({ force = false } = {}) {
    let source = capturedFileSource || await dbGet(FILE_SOURCE_KEY);
    if (!source) { await probeReadEndpoints('file'); source = capturedFileSource || await dbGet(FILE_SOURCE_KEY); }
    if (!source) throw new Error('Could not get the Library list. Open the Library page once, then try again.');
    const state = await getFileState();
    if (['running','error','partial'].includes(state.status) && state.next) return runFileScan(state.source || source, null, state);
    if (state.status === 'paused' && state.next && !force) return runFileScan(state.source || source, null, state);
    return runFileScan(source, null, null);
  }

  async function loadFileReport() {
    return { report: await makeReport(), state: await getFileState() };
  }

  async function stopFileSync() {
    fileStop = true;
    const state = await getFileState();
    await setFileState({ ...state, status: 'paused', message: 'Pausing after the current page…' });
  }

  function conversationCandidates(json) {
    const out = new Map();
    const seen = new Set();
    const walk = (node, depth = 0) => {
      if (!node || typeof node !== 'object' || depth > 10 || seen.has(node)) return;
      seen.add(node);
      if (!Array.isArray(node)) {
        const id = deepFind(node, ['conversation_id','conversationid','id']);
        const title = deepFind(node, ['title','name']);
        const updated = deepFind(node, ['update_time','updatetime','updated_at','updatedat']);
        const created = deepFind(node, ['create_time','createtime','created_at','createdat']);
        if (typeof id === 'string' && id.length >= 12 && typeof title === 'string') {
          out.set(id, { id, title: root.ChatGPTSmartClearCore.safeTitle(title), updatedAt: updated || null, createdAt: created || null });
        }
      }
      for (const value of Object.values(node)) if (value && typeof value === 'object') walk(value, depth + 1);
    };
    walk(json);
    return [...out.values()];
  }

  async function getChatState() { return cleanState(await dbGet(CHAT_STATE_KEY)) || { status: 'idle', pages: 0, scanned: 0 }; }
  async function setChatState(state) { await dbPut(CHAT_STATE_KEY, state); emit('chat-progress', state); }

  async function scanOneConversation(summary) {
    const cacheKey = `${CHAT_PREFIX}${summary.id}`;
    const old = await dbGet(cacheKey);
    if (old?.scanStatus === 'scanned' && old.scanVersion === SCAN_VERSION && old.updatedAt && summary.updatedAt && String(old.updatedAt) === String(summary.updatedAt)) return { skipped: true };
    const url = `/backend-api/conversation/${encodeURIComponent(summary.id)}`;
    const response = await apiFetch(url);
    if (!response.ok) throw new Error(`Conversation ${summary.id.slice(0, 8)}: HTTP ${response.status}`);
    const payload = await response.json();
    const conversation = payload?.conversation || payload?.data?.conversation || payload?.data || payload;
    const normalized = {
      ...conversation,
      id: summary.id,
      title: conversation?.title || summary.title,
      update_time: conversation?.update_time || summary.updatedAt,
      create_time: conversation?.create_time || summary.createdAt,
    };
    const result = root.ChatGPTSmartClearCore.scanConversation(normalized);
    // Persist metadata + findings with MASKED samples only (3 first / 3 last chars). No message bodies, no full secrets.
    const saved = {
      id: result.id,
      title: result.title,
      createdAt: result.createdAt,
      updatedAt: result.updatedAt || summary.updatedAt || null,
      messageCount: result.messageCount,
      scannedTextUnits: result.scannedTextUnits,
      maxSeverity: result.maxSeverity,
      recommendedAction: result.recommendedAction,
      findings: result.findings.map((f) => ({ ...f, samples: f.samples.map(({ masked, severity }) => ({ masked, severity })) })),
      scanStatus: 'scanned',
      scanVersion: SCAN_VERSION,
    };
    await dbPut(cacheKey, saved);
    return { skipped: false, result: saved };
  }

  async function runChatScan(source, firstJson = null, resumeState = null, limit = 0) {
    if (chatRunner) return chatRunner;
    if (deleting) throw new Error('Conversations are being deleted; wait for that to finish before scanning.');
    chatStop = false;
    chatRunner = (async () => {
      let current = resumeState?.next || source;
      let pages = Number(resumeState?.pages) || 0;
      let scanned = Number(resumeState?.scanned) || 0;
      let errors = Number(resumeState?.errors) || 0;
      let first = firstJson;
      const seenRequests = new Set();
      let newThisRun = 0;
      let batchDone = false;
      await dbPut(CHAT_SOURCE_KEY, source);
      await setChatState({ status: 'running', pages, scanned, errors, next: current, source, startedAt: resumeState?.startedAt || new Date().toISOString(), message: 'Starting conversation scan…' });
      try {
        while (!chatStop && pages < 5000) {
          const key = `${current.method}|${current.url}|${current.body || ''}`;
          if (seenRequests.has(key)) throw new Error('Conversation pagination loop detected.');
          seenRequests.add(key);
          const json = first || await fetchPage(current);
          first = null;
          const convos = conversationCandidates(json);
          if (!convos.length && pages === 0) throw new Error('Conversation list response did not contain recognizable conversation records.');
          const page = paginationInfo(json, current.url, current.body);
          const next = nextPage(current, page, convos.length);
          for (const summary of convos) {
            if (chatStop) break;
            if (limit > 0 && newThisRun >= limit) { batchDone = true; break; }
            let pause = 0;
            try {
              const result = await scanOneConversation(summary);
              if (!result.skipped) {
                scanned++; newThisRun++;
                // big chats are expensive for the server: wait longer after them
                pause = Math.min(5000, Math.round((result.result?.messageCount || 0) * 1.2));
              }
            } catch (error) {
              if (error.rateLimited) throw error; // stop the whole scan, do not mark the chat as failed
              errors++;
              await dbPut(`${CHAT_PREFIX}${summary.id}`, {
                id: summary.id, title: summary.title, updatedAt: summary.updatedAt,
                scanStatus: 'error', error: String(error?.message || error).slice(0, 120),
              });
            }
            await setChatState({ status: 'running', pages, scanned, errors, next: current, source, message: `Scanned ${scanned.toLocaleString('en-US')} conversations · ${errors} errors.` });
            if (pause > 0) await delay(pause);
          }
          if (limit > 0 && newThisRun >= limit) batchDone = true;
          if (batchDone) {
            await setChatState({ status: 'paused', pages, scanned, errors, total: page.total ?? null, source, next: current, startedAt: resumeState?.startedAt || new Date().toISOString(), updatedAt: new Date().toISOString(), completedAt: resumeState?.completedAt || null, coverage: 'in-progress', message: `Scanned ${newThisRun} chats this run. Click "Scan / Resume" to continue (stopped on purpose so ChatGPT does not rate-limit your account).` });
            break;
          }
          pages++;
          let effectiveOffset = page.offset;
          if (effectiveOffset === null) { try { effectiveOffset = Number(new URL(current.url, location.href).searchParams.get('offset') || 0); } catch { effectiveOffset = 0; } }
          const offsetEnd = page.total !== null && (effectiveOffset + convos.length) >= page.total;
          const canContinue = Boolean(next) && page.hasMore !== false && convos.length > 0 && !offsetEnd;
          const ended = !canContinue && !(page.hasMore === true && !next);
          const state = {
            status: chatStop ? 'paused' : canContinue ? 'running' : (ended ? 'complete' : 'partial'),
            pages, scanned, errors, total: page.total ?? null,
            source, next: canContinue ? next : null,
            startedAt: resumeState?.startedAt || new Date().toISOString(),
            updatedAt: new Date().toISOString(),
            completedAt: (!canContinue && !chatStop && ended) ? new Date().toISOString() : (resumeState?.completedAt || null),
            coverage: page.hasMore === true && !next ? 'incomplete-pagination-unknown' : canContinue ? 'in-progress' : 'pagination-ended',
            message: chatStop ? 'Paused. Checkpoint saved.' : canContinue ? `Processed list page ${pages}.` : 'Finished scanning the conversation list.'
          };
          await setChatState(state);
          if (!canContinue || chatStop) break;
          current = next;
          await delay(200);
        }
        if (pages >= 5000) throw new Error('Conversation safety limit reached (5,000 list pages).');
        const state = await getChatState();
        if (chatStop) await setChatState({ ...state, status: 'paused', next: current, message: 'Paused; progress saved.' });
        else if (state.status === 'running') await setChatState({ ...state, status: 'complete', next: null, completedAt: new Date().toISOString(), message: 'Conversation scan complete.' });
        const report = await loadChatReport();
        emit('chat-report', report);
        return report;
      } catch (error) {
        const state = await getChatState();
        if (error.rateLimited) {
          await setChatState({ ...state, status: 'paused', next: current, error: null, updatedAt: new Date().toISOString(), rateLimitedUntil: NET.cooldownUntil, message: `${error.message} Stopped to protect your account; progress saved.` });
          const report = await loadChatReport();
          emit('chat-report', report);
          return report;
        }
        await setChatState({ ...state, status: 'error', error: String(error?.message || error), updatedAt: new Date().toISOString(), message: `Interrupted: ${String(error?.message || error)}. Checkpoint kept.` });
        throw error;
      } finally { chatRunner = null; }
    })();
    return chatRunner;
  }

  async function startChatSync({ force = false, limit = 0 } = {}) {
    let source = capturedChatSource || await dbGet(CHAT_SOURCE_KEY);
    if (!source) { await probeReadEndpoints('chat'); source = capturedChatSource || await dbGet(CHAT_SOURCE_KEY); }
    if (!source) throw new Error('Could not get the conversation list. Use ChatGPT normally (sidebar) for a moment, then try again.');
    const state = await getChatState();
    if (['running','error','partial'].includes(state.status) && state.next) return runChatScan(state.source || source, null, state, limit);
    if (state.status === 'paused' && state.next && !force) return runChatScan(state.source || source, null, state, limit);
    return runChatScan(source, null, null, limit);
  }

  async function loadChatReport() {
    const rows = await dbPrefix(CHAT_PREFIX);
    const current = rows.filter((x) => x.scanStatus === 'scanned' && x.scanVersion === SCAN_VERSION);
    const results = current.filter((x) => x.findings?.length);
    const scanned = current.length;
    const summary = {
      totalConversations: scanned,
      flaggedConversations: results.length,
      totalFindings: results.reduce((sum, c) => sum + c.findings.reduce((s, f) => s + f.count, 0), 0),
      critical: results.filter((c) => c.maxSeverity === 'critical').length,
      high: results.filter((c) => c.maxSeverity === 'high').length,
      review: results.filter((c) => c.maxSeverity === 'review').length,
      info: results.filter((c) => c.maxSeverity === 'info').length,
    };
    const rank = { info: 1, review: 2, high: 3, critical: 4 };
    results.sort((a, b) => rank[b.maxSeverity] - rank[a.maxSeverity] || String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
    return { summary, results, state: await getChatState() };
  }

  async function stopChatSync() {
    chatStop = true;
    const state = await getChatState();
    await setChatState({ ...state, status: 'paused', message: 'Pausing after the current conversation…' });
  }

  // ---- Library file operations: view / download / delete.
  // The private ChatGPT endpoints are not documented, so candidates are tried in order (first 2xx wins) and
  // a DELETE the ChatGPT UI itself performs is learned and tried first. Failures report every attempt.
  const DELETE_TEMPLATE_KEY = 'meta:file-delete-template';
  const sourceCache = new Map();  // item id -> { url } | { blob }
  const previewCache = new Map(); // item id -> display URL | null
  let probeMisses = 0;            // consecutive items for which every download endpoint failed
  const enc = encodeURIComponent;
  const sameOrigin = (u) => { try { return new URL(u, location.href).origin === location.origin; } catch { return false; } };

  async function authedGet(path) {
    return apiFetch(path, { accept: '*/*' });
  }

  function downloadCandidatePaths(item) {
    const ids = [...new Set([item.fileId, item.libraryFileId, item.id].filter(Boolean))];
    const paths = [];
    for (const fid of ids) paths.push(`/backend-api/files/${enc(fid)}/download`, `/backend-api/files/download/${enc(fid)}`);
    const lib = item.libraryFileId || item.id;
    paths.push(`/backend-api/files/library/${enc(lib)}/download`, `/backend-api/files/library/files/${enc(lib)}/download`);
    return [...new Set(paths)];
  }


  async function resolveFileSource(item) {
    if (sourceCache.has(item.id)) return sourceCache.get(item.id);
    const attempts = [];
    const remember = (src) => { sourceCache.set(item.id, src); probeMisses = 0; return src; };
    const hintedFirst = item.downloadUrl || urlHints.get(item.id)?.downloadUrl;
    if (hintedFirst) return remember({ url: new URL(hintedFirst, location.href).href });
    if (probeMisses < 3) {
      {
        for (const path of downloadCandidatePaths(item)) {
          try {
            const r = await authedGet(path);
            if (!r.ok) { attempts.push(`${r.status} ${path}`); continue; }
            if (/json/i.test(r.headers.get('content-type') || '')) {
              const json = await r.json();
              const u = deepFind(json, ['download_url', 'downloadurl', 'url', 'signed_url']);
              if (typeof u === 'string' && u) return remember({ url: new URL(u, location.href).href });
              attempts.push(`no url in ${path}`);
            } else {
              return remember({ blob: await r.blob() });
            }
          } catch (error) { if (error.rateLimited) throw error; attempts.push(`${error.message} ${path}`); }
        }
      }
    } else attempts.push('download endpoints skipped after repeated failures');
    probeMisses += 1;
    throw new Error(`Could not get a download link. Tried: ${attempts.slice(0, 4).join('; ')}`);
  }

  async function toDisplayUrl(src) {
    if (src.blob) return URL.createObjectURL(src.blob);
    if (!sameOrigin(src.url)) return src.url;
    const u = new URL(src.url);
    const r = await authedGet(u.pathname + u.search);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return URL.createObjectURL(await r.blob());
  }

  async function getImagePreview(item) {
    if (previewCache.has(item.id)) return previewCache.get(item.id);
    let result = null;
    let transient = false;
    const thumb = item.thumbnailUrl || urlHints.get(item.id)?.thumbnailUrl;
    if (thumb) {
      try { result = await toDisplayUrl({ url: new URL(thumb, location.href).href }); }
      catch (error) { if (error.rateLimited) transient = true; }
    }
    if (!result) {
      try { result = await toDisplayUrl(await resolveFileSource(item)); }
      catch (error) { if (error.rateLimited) transient = true; }
    }
    if (!transient) previewCache.set(item.id, result);
    return result;
  }

  async function getFullImage(item) {
    return toDisplayUrl(await resolveFileSource(item));
  }

  async function downloadFile(item) {
    const src = await resolveFileSource(item);
    let blob = src.blob || null;
    if (!blob) {
      try {
        const r = sameOrigin(src.url) ? await authedGet(new URL(src.url).pathname + new URL(src.url).search) : await nativeFetch(src.url, { credentials: 'omit', cache: 'no-store' });
        if (r.ok) blob = await r.blob();
      } catch {}
    }
    const a = document.createElement('a');
    a.download = item.name; a.rel = 'noopener';
    if (blob) a.href = URL.createObjectURL(blob); else { a.href = src.url; a.target = '_blank'; }
    document.body.appendChild(a); a.click(); a.remove();
    if (blob) setTimeout(() => URL.revokeObjectURL(a.href), 30000);
    return { viaBlob: Boolean(blob) };
  }

  async function openFile(item) {
    const src = await resolveFileSource(item);
    const a = document.createElement('a');
    a.href = src.blob ? URL.createObjectURL(src.blob) : src.url;
    a.target = '_blank'; a.rel = 'noopener noreferrer';
    document.body.appendChild(a); a.click(); a.remove();
  }

  async function learnDeleteTemplate(url) {
    const u = new URL(url, location.href);
    const segs = u.pathname.split('/');
    const rows = await dbPrefix(FILE_PREFIX);
    for (let i = segs.length - 1; i >= 0; i -= 1) {
      let seg; try { seg = decodeURIComponent(segs[i]); } catch { continue; }
      if (seg.length < 8) continue;
      const hit = rows.find((r) => r.libraryFileId === seg || r.fileId === seg || r.id === seg);
      if (!hit) continue;
      const kind = hit.libraryFileId === seg ? 'library' : hit.fileId === seg ? 'file' : 'id';
      segs[i] = '{id}';
      await dbPut(DELETE_TEMPLATE_KEY, { method: 'DELETE', path: segs.join('/'), kind, learnedAt: new Date().toISOString() });
      return;
    }
  }

  let deleteWorked = false; // true once any DELETE succeeded this session: then a 404 means "already gone", not "wrong endpoint"

  async function deleteLibraryFile(item) {
    const learned = await dbGet(DELETE_TEMPLATE_KEY);
    const pick = (kind) => kind === 'library' ? (item.libraryFileId || item.id) : kind === 'file' ? (item.fileId || item.id) : item.id;
    const candidates = [];
    if (learned?.path) candidates.push({ method: learned.method || 'DELETE', path: learned.path.replace('{id}', enc(pick(learned.kind))) });
    if (item.fileId) candidates.push({ method: 'DELETE', path: `/backend-api/files/${enc(item.fileId)}` });
    if (item.libraryFileId) candidates.push({ method: 'DELETE', path: `/backend-api/files/library/${enc(item.libraryFileId)}` });
    candidates.push({ method: 'DELETE', path: `/backend-api/files/library/files/${enc(item.libraryFileId || item.id)}` });
    const forget = async () => {
      await dbDelete(`${FILE_PREFIX}${item.id}`);
      sourceCache.delete(item.id); previewCache.delete(item.id); urlHints.delete(item.id);
    };
    const seen = new Set();
    const statuses = [];
    let all404 = true;
    for (const c of candidates) {
      const key = `${c.method} ${c.path}`;
      if (seen.has(key)) continue;
      seen.add(key);
      for (let attempt = 0; attempt < 2; attempt += 1) {
        try {
          const r = await apiFetch(c.path, { method: c.method });
          if (r.ok || r.status === 204) { deleteWorked = true; await forget(); return { path: c.path }; }
          statuses.push(r.status);
          if (r.status !== 404) all404 = false;
          if (r.status >= 500 && attempt === 0) { await delay(1200); continue; } // transient server error: one retry
        } catch (error) {
          if (error.rateLimited) throw error;
          all404 = false; statuses.push('network');
          if (attempt === 0) { await delay(1200); continue; }
        }
        break;
      }
    }
    if (all404 && deleteWorked) { await forget(); return { gone: true }; }
    const reason = statuses.length && statuses.every((x) => x === 404)
      ? 'ChatGPT returned 404 (file not found, or the delete endpoint differs from the guess)'
      : `ChatGPT returned ${[...new Set(statuses)].join(', ')}`;
    throw new Error(reason);
  }

  async function deleteFiles(items, onProgress) {
    if (fileRunner) throw new Error('Pause the Library sync before deleting.');
    if (deletingFiles) throw new Error('Another file deletion is in progress.');
    deletingFiles = true;
    const done = [];
    const gone = [];
    const failed = [];
    let stopped = '';
    try {
      for (let i = 0; i < items.length; i += 1) {
        try {
          const r = await deleteLibraryFile(items[i]);
          (r.gone ? gone : done).push(items[i].id);
        } catch (error) {
          if (error.rateLimited) { stopped = 'ChatGPT is rate limiting requests, so deletion stopped. The remaining files were not deleted; try again in a few minutes.'; break; }
          failed.push({ id: items[i].id, name: items[i].name, error: String(error?.message || error) });
        }
        if (onProgress) onProgress({ index: i + 1, total: items.length, done: done.length + gone.length, failed: failed.length });
        await delay(600);
      }
    } finally { deletingFiles = false; }
    emit('file-report', { report: await makeReport(), state: await getFileState() });
    return { done, gone, failed, stopped };
  }

  // ---- Reveal: re-fetch one conversation and return findings WITH full values. Nothing is persisted.
  async function revealConversation(id) {
    const url = `/backend-api/conversation/${encodeURIComponent(id)}`;
    const response = await apiFetch(url);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const payload = await response.json();
    const conversation = payload?.conversation || payload?.data?.conversation || payload?.data || payload;
    const result = root.ChatGPTSmartClearCore.scanConversation({ ...conversation, id });
    await delay(120);
    return result.findings;
  }

  // ---- Delete (hide) conversations. Same call the ChatGPT UI uses: PATCH {is_visible:false}.
  async function deleteConversation(id) {
    const url = `/backend-api/conversation/${encodeURIComponent(id)}`;
    const response = await apiFetch(url, { method: 'PATCH', body: JSON.stringify({ is_visible: false }) });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    await dbDelete(`${CHAT_PREFIX}${id}`);
  }

  async function deleteConversations(ids, onProgress) {
    if (chatRunner) throw new Error('Pause the scan before deleting.');
    if (deleting) throw new Error('Another deletion is in progress.');
    deleting = true;
    const done = [];
    const failed = [];
    try {
      for (let i = 0; i < ids.length; i += 1) {
        try { await deleteConversation(ids[i]); done.push(ids[i]); }
        catch (error) { failed.push({ id: ids[i], error: String(error?.message || error) }); }
        if (onProgress) onProgress({ index: i + 1, total: ids.length, done: done.length, failed: failed.length });
        await delay(350);
      }
    } finally { deleting = false; }
    emit('chat-report', await loadChatReport());
    return { done, failed };
  }

  // Passive only: remember what the PAGE itself fetched. This sends no requests of our own and never starts a scan.
  async function handleLibraryCapture(source, json) {
    capturedFileSource = source;
    await dbPut(FILE_SOURCE_KEY, source);
    if (fileRunner || deletingFiles) return;
    const fresh = fileCandidates(json);
    if (!fresh.length) return;
    await dbBulkPut(fresh.map((x) => [`${FILE_PREFIX}${x.id}`, stripHints(x)]));
    emit('file-report', { report: await makeReport(), state: await getFileState() });
  }

  async function handleChatCapture(source) {
    capturedChatSource = source;
    await dbPut(CHAT_SOURCE_KEY, source);
  }

  // Fetch observer (main world because @grant none).
  root.fetch = async function (input, init) {
    const req = input instanceof Request ? input : null;
    const url = req ? req.url : String(input);
    const method = String(init?.method || req?.method || 'GET').toUpperCase();
    const bodyPromise = method === 'POST' ? requestBody(input, init) : Promise.resolve(null);
    const response = await nativeFetch(input, init);
    if (response.ok && method === 'DELETE') {
      try { if (new URL(url, location.href).pathname.startsWith('/backend-api/files/')) learnDeleteTemplate(url).catch(() => {}); } catch {}
    }
    if (response.ok && method !== 'PATCH' && (isLibraryRequest(url) || isChatListRequest(url))) {
      try {
        const json = await response.clone().json();
        const body = await bodyPromise;
        const source = safeRequestSource(url, method, body);
        if (isLibraryRequest(url) && fileCandidates(json).length) handleLibraryCapture(source, json).catch(() => {});
        else if (isChatListRequest(url) && conversationCandidates(json).length) handleChatCapture(source, json).catch(() => {});
      } catch {}
    }
    return response;
  };

  if (root.XMLHttpRequest?.prototype) {
    const xhrOpen = root.XMLHttpRequest.prototype.open;
    const xhrSend = root.XMLHttpRequest.prototype.send;
    root.XMLHttpRequest.prototype.open = function (method, url, ...rest) {
      try { this.__smartClearRequest = { method: String(method || 'GET').toUpperCase(), url: new URL(String(url || ''), location.href).href }; }
      catch { this.__smartClearRequest = null; }
      return xhrOpen.call(this, method, url, ...rest);
    };
    root.XMLHttpRequest.prototype.send = function (body) {
      const meta = this.__smartClearRequest;
      if (meta && (isLibraryRequest(meta.url) || isChatListRequest(meta.url))) {
        this.addEventListener('loadend', () => {
          try {
            if (this.status < 200 || this.status >= 300 || typeof this.responseText !== 'string') return;
            const json = JSON.parse(this.responseText);
            const source = safeRequestSource(meta.url, meta.method, typeof body === 'string' ? body : null);
            if (isLibraryRequest(meta.url) && fileCandidates(json).length) handleLibraryCapture(source, json).catch(() => {});
            else if (isChatListRequest(meta.url) && conversationCandidates(json).length) handleChatCapture(source, json).catch(() => {});
          } catch {}
        }, { once: true });
      }
      return xhrSend.call(this, body);
    };
  }

  // Only called when the user starts a scan and no list request has been observed yet.
  async function probeReadEndpoints(kind) {
    const probes = [
      { kind: 'chat', url: '/backend-api/conversations?offset=0&limit=28&order=updated' },
      { kind: 'file', url: '/backend-api/files/library/files?offset=0&limit=100' },
      { kind: 'file', url: '/backend-api/files/library/nodes?offset=0&limit=100' },
      { kind: 'file', url: '/backend-api/files/library?offset=0&limit=100' },
    ].filter((probe) => probe.kind === kind);
    for (const probe of probes) {
      try {
        const response = await apiFetch(probe.url);
        if (!response.ok) continue;
        const json = await response.json();
        const source = safeRequestSource(new URL(probe.url, location.href).href, 'GET', null);
        if (probe.kind === 'chat' && conversationCandidates(json).length) { await handleChatCapture(source); return true; }
        if (probe.kind === 'file' && fileCandidates(json).length) { await handleLibraryCapture(source, json); return true; }
      } catch (error) { if (error.rateLimited) throw error; }
    }
    return false;
  }

  // Nothing runs by itself. A run interrupted by a reload is shown as "paused" until the user resumes it.
  async function recover() {
    try {
      const [fileState, chatState, cooldown] = await Promise.all([getFileState(), getChatState(), dbGet('meta:net-cooldown')]);
      if (cooldown?.until > Date.now()) NET.cooldownUntil = cooldown.until;
      if (fileState.status === 'running') await setFileState({ ...fileState, status: 'paused', message: 'Stopped when the page reloaded. Click "Sync Library" to continue.' });
      if (chatState.status === 'running') await setChatState({ ...chatState, status: 'paused', message: 'Stopped when the page reloaded. Click "Scan / Resume" to continue.' });
      emit('engine-ready', { fileState, chatState });
    } catch (error) {
      emit('engine-error', { message: String(error?.message || error) });
    }
  }

  root.ChatGPTSmartClearEngine = {
    startFileSync, stopFileSync, loadFileReport, getFileState,
    startChatSync, stopChatSync, loadChatReport, getChatState,
    deleteConversations, revealConversation, getNetStatus, detectPlan,
    getImagePreview, getFullImage, downloadFile, openFile, deleteFiles,
    fileCandidates, conversationCandidates, paginationInfo, nextPage,
  };
  recover();
})(typeof window !== 'undefined' ? window : globalThis);

/* ================================== UI ==================================== */
(function () {
  'use strict';

  if (!/^https:\/\/chatgpt\.com\//.test(location.href)) return;
  if (document.getElementById('chatgpt-smart-clear-host')) return;

  const core = globalThis.ChatGPTSmartClearCore;
  const libraryCore = globalThis.ChatGPTSmartClearLibrary;
  if (!core || !libraryCore) {
    console.error('[ChatGPT Smart Clear] Core modules did not initialize.');
    return;
  }

  const host = document.createElement('div');
  host.id = 'chatgpt-smart-clear-host';
  host.style.cssText = 'position:fixed;right:20px;bottom:20px;z-index:2147483647;pointer-events:auto;isolation:isolate';
  const root = host.attachShadow({ mode: 'open' });

  root.innerHTML = `
    <style>
      :host { all: initial; }
      * { box-sizing: border-box; }
      [hidden] { display: none !important; }
      button, input, select { font-family: inherit; font-size: inherit; color: inherit; }

      .panel {
        --bg:#ffffff; --sf:#f7f8fa; --sf2:#eceff3; --b:#e1e5ea; --tx:#111827; --mu:#667085; --ac:#2563eb;
        --crit:#dc2626; --high:#ea580c; --rev:#2563eb; --info:#6b7280; --ok:#15803d; --shadow:0 12px 40px rgba(16,24,40,.2);
        position:relative; width:min(980px,calc(100vw - 32px)); height:min(84vh,820px); min-height:420px;
        display:flex; flex-direction:column; overflow:hidden;
        background:var(--bg); color:var(--tx); border:1px solid var(--b); border-radius:14px; box-shadow:var(--shadow);
        font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif; font-size:13px; line-height:1.5;
      }
      .panel[data-theme="dark"] {
        --bg:#0f1115; --sf:#161a21; --sf2:#1e232c; --b:#2a303b; --tx:#e7e9ee; --mu:#8e97a6; --ac:#4c8dff;
        --crit:#f05252; --high:#fb923c; --rev:#60a5fa; --info:#9ca3af; --ok:#4ade80; --shadow:0 12px 40px rgba(0,0,0,.65);
      }

      /* header */
      .hd { display:flex; align-items:center; gap:20px; padding:0 14px 0 20px; height:52px; flex:0 0 auto; border-bottom:1px solid var(--b); background:var(--bg); }
      .brand { display:flex; flex-direction:column; line-height:1.2; min-width:150px; }
      .brand b { font-size:14px; font-weight:650; letter-spacing:.1px; }
      .brand small { font-size:10.5px; color:var(--mu); }
      .tabs { display:flex; align-self:stretch; gap:4px; flex:1; }
      .tab { position:relative; border:0; background:transparent; color:var(--mu); padding:0 14px; cursor:pointer; font-weight:550; font-size:13px; display:flex; align-items:center; gap:8px; }
      .tab:hover { color:var(--tx); }
      .tab.active { color:var(--tx); }
      .tab.active::after { content:""; position:absolute; left:10px; right:10px; bottom:-1px; height:2px; background:var(--ac); border-radius:2px; }
      .count { min-width:20px; padding:0 6px; height:18px; display:inline-flex; align-items:center; justify-content:center; border-radius:9px; background:var(--sf2); color:var(--mu); font-size:11px; font-weight:600; font-variant-numeric:tabular-nums; }

      .icon-btn { width:28px; height:28px; display:inline-grid; place-items:center; border:1px solid transparent; background:transparent; border-radius:6px; cursor:pointer; color:var(--mu); text-decoration:none; }
      .icon-btn:hover:not(:disabled) { background:var(--sf2); color:var(--tx); }
      .icon-btn:disabled { opacity:.35; cursor:not-allowed; }
      .icon-btn.on { color:var(--ac); background:color-mix(in srgb,var(--ac) 12%,transparent); }
      .icon-btn.danger:hover:not(:disabled) { color:var(--crit); background:color-mix(in srgb,var(--crit) 12%,transparent); }

      /* body & layout */
      .body { flex:1; min-height:0; display:flex; flex-direction:column; }
      .section { display:none; flex:1; min-height:0; flex-direction:column; }
      .section.active { display:flex; }
      .area { flex:1; min-height:0; display:flex; flex-direction:column; }

      .toolbar { display:flex; align-items:center; gap:8px; padding:12px 18px 10px; flex:0 0 auto; flex-wrap:wrap; }
      .grow { flex:1; }
      .btn { height:32px; padding:0 14px; border:1px solid var(--b); background:var(--bg); border-radius:8px; cursor:pointer; font-weight:550; font-size:12.5px; white-space:nowrap; }
      .btn:hover:not(:disabled) { background:var(--sf2); }
      .btn:disabled { opacity:.4; cursor:not-allowed; }
      .btn.primary { background:var(--ac); border-color:var(--ac); color:#fff; }
      .btn.primary:hover:not(:disabled) { filter:brightness(1.08); background:var(--ac); }
      .btn.danger { background:var(--crit); border-color:var(--crit); color:#fff; }
      .btn.danger:hover:not(:disabled) { filter:brightness(1.08); background:var(--crit); }
      .btn.sm { height:28px; padding:0 10px; font-size:12px; }
      .btn.ghost { border-color:transparent; background:transparent; color:var(--mu); }
      .btn.ghost:hover:not(:disabled) { color:var(--tx); background:var(--sf2); }
      .state { color:var(--mu); font-size:12px; max-width:520px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; display:flex; align-items:center; gap:7px; }
      .state::before { content:""; width:7px; height:7px; border-radius:50%; background:var(--info); flex:0 0 auto; }
      .state.ok::before { background:var(--ok); } .state.ok { color:var(--tx); }
      .state.error::before { background:var(--crit); } .state.error { color:var(--crit); }
      .state.run::before { background:var(--ac); animation:pulse 1.1s infinite; }
      @keyframes pulse { 50% { opacity:.25; } }
      .pbar { height:2px; background:var(--b); flex:0 0 auto; }
      .pbar > i { display:block; height:100%; width:0; background:var(--ac); transition:width .2s linear; }

      /* metrics / filters */
      .metrics { display:flex; align-items:center; gap:12px; padding:12px 18px 0; flex:0 0 auto; flex-wrap:wrap; }
      .seg { display:inline-flex; border:1px solid var(--b); border-radius:8px; overflow:hidden; background:var(--bg); }
      .seg button { border:0; border-right:1px solid var(--b); background:transparent; padding:6px 14px; cursor:pointer; display:flex; flex-direction:column; align-items:flex-start; min-width:86px; position:relative; }
      .seg button:last-child { border-right:0; }
      .seg button:hover { background:var(--sf); }
      .seg button.active { background:var(--sf2); }
      .seg button.active::after { content:""; position:absolute; left:0; right:0; bottom:0; height:2px; background:var(--c,var(--tx)); }
      .seg .k { font-size:11px; color:var(--mu); font-weight:550; }
      .seg .v { font-size:18px; font-weight:650; line-height:1.2; font-variant-numeric:tabular-nums; color:var(--c,var(--tx)); }
      .scanned { margin-left:auto; text-align:right; color:var(--mu); font-size:11.5px; }
      .scanned b { color:var(--tx); font-size:15px; font-weight:650; display:block; line-height:1.2; font-variant-numeric:tabular-nums; }

      .filters { display:flex; align-items:center; gap:12px; padding:12px 18px 10px; flex:0 0 auto; flex-wrap:wrap; }
      .search, .field { height:32px; border:1px solid var(--b); border-radius:8px; padding:0 10px; background:var(--bg); outline:none; min-width:0; }
      .search:focus, .field:focus { border-color:var(--ac); }
      .search { flex:1 1 240px; }
      .switch { display:inline-flex; align-items:center; gap:8px; cursor:pointer; user-select:none; font-weight:550; }
      .switch input { position:absolute; opacity:0; width:0; height:0; }
      .switch .track { width:34px; height:20px; border-radius:10px; background:var(--b); position:relative; transition:background .15s; flex:0 0 auto; }
      .switch .track::after { content:""; position:absolute; top:2px; left:2px; width:16px; height:16px; border-radius:50%; background:#fff; box-shadow:0 1px 2px rgba(0,0,0,.3); transition:transform .15s; }
      .switch input:checked + .track { background:var(--ac); }
      .switch input:checked + .track::after { transform:translateX(14px); }
      .switch input:focus-visible + .track { outline:2px solid var(--ac); outline-offset:2px; }

      .selbar { display:flex; align-items:center; gap:10px; padding:8px 18px; flex:0 0 auto; font-size:12px; }
      .selbar .muted { color:var(--mu); }
      .chk { display:inline-flex; align-items:center; gap:8px; cursor:pointer; font-weight:550; }
      input[type=checkbox] { width:15px; height:15px; margin:0; accent-color:var(--ac); cursor:pointer; flex:0 0 auto; }

      .list { flex:1; min-height:0; overflow:auto; overscroll-behavior:contain; padding:12px 18px 16px; display:flex; flex-direction:column; gap:10px; }

      /* conversation block */
      .conv { border:1px solid var(--b); border-left:3px solid var(--c,var(--info)); border-radius:8px; background:var(--bg); flex:0 0 auto; }
      .conv.sel { background:color-mix(in srgb,var(--ac) 5%,var(--bg)); border-color:color-mix(in srgb,var(--ac) 40%,var(--b)); border-left-color:var(--c,var(--info)); }
      .conv-h { display:flex; align-items:center; gap:12px; padding:10px 12px; }
      .conv-t { flex:1; min-width:0; }
      .conv-title { font-weight:600; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
      .conv-meta { color:var(--mu); font-size:11.5px; }
      .acts { display:flex; gap:2px; }
      .frows { border-top:1px solid var(--b); }
      .frow { display:grid; grid-template-columns:190px minmax(0,1fr) 76px; align-items:center; gap:12px; padding:7px 14px 7px 40px; border-top:1px solid var(--b); }
      .frow:first-child { border-top:0; }
      .ftype { color:var(--mu); font-weight:550; font-size:12px; }
      .ftype em { font-style:normal; color:var(--mu); opacity:.8; margin-left:6px; font-weight:500; }
      .fval { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; color:var(--tx); overflow-wrap:anywhere; user-select:text; }
      .fval.shown { background:color-mix(in srgb,var(--c) 10%,transparent); border-radius:4px; padding:2px 6px; margin-left:-6px; }
      .frow .badge { justify-self:end; }

      .badge { display:inline-flex; align-items:center; height:20px; padding:0 8px; border-radius:4px; font-size:11px; font-weight:650; letter-spacing:.02em; color:var(--c); background:color-mix(in srgb,var(--c) 11%,transparent); border:1px solid color-mix(in srgb,var(--c) 28%,transparent); white-space:nowrap; }
      .s-critical { --c:var(--crit); } .s-high { --c:var(--high); } .s-review { --c:var(--rev); } .s-info { --c:var(--info); }

      .empty { padding:42px 12px; text-align:center; color:var(--mu); border:1px dashed var(--b); border-radius:8px; }
      .more { align-self:center; }
      details.note { margin:0; padding:7px 18px; font-size:11.5px; color:var(--mu); flex:0 0 auto; border-top:1px solid var(--b); background:var(--bg); }
      details.note summary { cursor:pointer; font-weight:600; }
      details.note p { margin:4px 0 0; }

      /* storage */
      .usage { margin:14px 18px 0; padding:14px 16px 12px; border:1px solid var(--b); border-radius:12px; background:var(--sf); display:grid; grid-template-columns:minmax(0,1fr) 250px; gap:6px 28px; flex:0 0 auto; }
      .usage-main { min-width:0; }
      .usage-h { display:flex; align-items:baseline; gap:10px; flex-wrap:wrap; margin-bottom:10px; }
      .usage-big { font-size:24px; font-weight:650; letter-spacing:-.3px; font-variant-numeric:tabular-nums; }
      .usage-sub { color:var(--mu); font-size:12.5px; }
      .usage-h .plan { margin-left:auto; height:28px; font-size:12px; }
      .ubar i.free { background:transparent; cursor:default; min-width:0; }
      .lg.free { cursor:default; } .lg.free:hover { background:transparent; } .lg.free .dot { background:var(--sf2); box-shadow:inset 0 0 0 1px var(--b); }
      .ubar.over { box-shadow:0 0 0 1px var(--crit); }
      .ubar { display:flex; gap:2px; height:12px; border-radius:6px; overflow:hidden; background:var(--sf2); }
      .ubar i { display:block; min-width:3px; background:var(--c); cursor:pointer; transition:opacity .15s; }
      .ubar.filtered i:not(.on) { opacity:.28; }
      .ulegend { display:grid; grid-template-columns:repeat(auto-fill,minmax(150px,1fr)); gap:4px 12px; margin-top:12px; }
      .lg { display:flex; align-items:flex-start; gap:9px; border:0; background:transparent; padding:4px 6px; margin:0 -6px; border-radius:6px; cursor:pointer; text-align:left; min-width:0; }
      .lg:hover { background:var(--sf2); }
      .lg.on { background:var(--sf2); box-shadow:inset 0 0 0 1px var(--b); }
      .lg .dot { width:9px; height:9px; border-radius:50%; background:var(--c); flex:0 0 auto; margin-top:5px; }
      .lg .tx { display:flex; flex-direction:column; min-width:0; line-height:1.3; }
      .lg .nm { font-weight:550; white-space:nowrap; }
      .lg .sz { color:var(--mu); font-size:12px; font-variant-numeric:tabular-nums; white-space:nowrap; }
      .usage-note { grid-column:1 / -1; color:var(--mu); font-size:11.5px; margin-top:4px; }
      .top { border-left:1px solid var(--b); padding-left:24px; min-width:0; }
      .top h4 { margin:0 0 6px; font-size:11px; color:var(--mu); font-weight:650; text-transform:uppercase; letter-spacing:.05em; }
      .topitem { display:flex; gap:10px; align-items:center; width:100%; border:0; background:transparent; padding:3px 0; cursor:pointer; text-align:left; border-radius:4px; }
      .topitem:hover .tn { text-decoration:underline; }
      .topitem .tn { flex:1; min-width:0; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
      .topitem .ts { color:var(--mu); font-size:12px; font-variant-numeric:tabular-nums; }
      .t-image { --c:#4c8dff; } .t-document { --c:#8b7cf6; } .t-spreadsheet { --c:#2fae75; } .t-presentation { --c:#d99a2b; }
      .t-archive { --c:#e5624f; } .t-media { --c:#2fb5c1; } .t-code { --c:#8f98a8; } .t-other, .t-unknown { --c:#6f7787; }

      .thead, .trow { display:grid; grid-template-columns:22px 40px minmax(0,1fr) 86px 72px 104px; gap:12px; align-items:center; padding:0 18px; }
      .thead { white-space:nowrap; height:32px; color:var(--mu); font-size:11px; font-weight:650; text-transform:uppercase; letter-spacing:.05em; border-top:1px solid var(--b); border-bottom:1px solid var(--b); flex:0 0 auto; margin-top:10px; }
      .tbody { flex:1; min-height:0; overflow:auto; overscroll-behavior:contain; }
      .trow { min-height:50px; padding-top:7px; padding-bottom:7px; border-bottom:1px solid var(--b); }
      .trow:hover { background:var(--sf); }
      .trow.sel { background:color-mix(in srgb,var(--ac) 7%,transparent); }
      .fname { font-weight:550; overflow-wrap:anywhere; line-height:1.35; }
      .labels { display:flex; flex-wrap:wrap; gap:4px; margin-top:3px; }
      .labels:empty { display:none; }
      .labels .badge { height:17px; font-size:10.5px; padding:0 6px; }
      .r { text-align:right; font-variant-numeric:tabular-nums; }
      .dim { color:var(--mu); font-size:12px; }
      .thumb { width:38px; height:38px; border-radius:8px; border:1px solid var(--b); background:var(--sf2); display:grid; place-items:center; font-size:9.5px; font-weight:700; color:var(--mu); letter-spacing:.04em; overflow:hidden; cursor:pointer; }
      .thumb.has-img { background:transparent; }
      .thumb img { width:100%; height:100%; object-fit:cover; display:block; }
      .trow .acts { justify-content:flex-end; }
      .dlg.viewer { width:min(780px,calc(100% - 32px)); }
      .vhead { display:flex; align-items:flex-start; justify-content:space-between; gap:12px; margin-bottom:10px; }
      .vhead h3 { margin:0; overflow-wrap:anywhere; }
      .vhead p { margin:2px 0 0; font-size:12px; }
      .vstage { min-height:220px; max-height:58vh; display:grid; place-items:center; background:var(--sf); border:1px solid var(--b); border-radius:8px; overflow:auto; padding:8px; color:var(--mu); text-align:center; }
      .vstage img { max-width:100%; max-height:54vh; object-fit:contain; border-radius:4px; display:block; }

      /* modal */
      .modal { position:absolute; inset:0; background:rgba(8,10,14,.55); display:grid; place-items:center; z-index:10; }
      .dlg { width:min(430px,calc(100% - 32px)); background:var(--bg); border:1px solid var(--b); border-radius:10px; padding:18px 18px 14px; box-shadow:var(--shadow); }
      .dlg h3 { margin:0 0 6px; font-size:15px; font-weight:650; }
      .dlg p { margin:0 0 6px; color:var(--mu); }
      .dlg .warn { color:var(--tx); background:color-mix(in srgb,var(--high) 10%,transparent); border:1px solid color-mix(in srgb,var(--high) 30%,transparent); border-radius:6px; padding:8px 10px; margin:10px 0 0; font-size:12px; }
      .dlg .warn.mono { white-space:pre-wrap; overflow-wrap:anywhere; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:11px; max-height:46vh; overflow:auto; user-select:text; }
      .dlg-f { display:flex; justify-content:flex-end; gap:8px; margin-top:16px; }

      .fab { position:fixed; right:20px; bottom:20px; height:36px; padding:0 14px; border-radius:18px; background:var(--tx,#111827); color:var(--bg,#fff); border:0; cursor:pointer; box-shadow:0 6px 20px rgba(0,0,0,.3); font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif; font-weight:600; font-size:12.5px; display:flex; align-items:center; gap:8px; }
      .fab .count { background:var(--crit,#dc2626); color:#fff; }
      @media (max-width:720px) { .frow { grid-template-columns:1fr; gap:3px; padding-left:14px; } .frow .badge { justify-self:start; } .thead { display:none; } .trow { grid-template-columns:22px 40px minmax(0,1fr) 104px; } .trow > :nth-child(4), .trow > :nth-child(5) { display:none; } .usage { grid-template-columns:1fr; } .top { display:none; } }
      @media (max-height:700px) { .top { display:none; } .usage { grid-template-columns:1fr; } }
    </style>

    <section class="panel" id="panel" data-theme="light" aria-label="ChatGPT Smart Clear">
      <header class="hd">
        <div class="brand"><b>Smart Clear</b><small>v0.9.0 · runs locally</small></div>
        <nav class="tabs">
          <button class="tab" data-tab="security">Sensitive data <span class="count" id="tab-n-sec">0</span></button>
          <button class="tab active" data-tab="storage">Storage <span class="count" id="tab-n-sto">0</span></button>
        </nav>
                <button class="icon-btn" id="close" title="Collapse" aria-label="Collapse"></button>
      </header>

      <main class="body">
        <!-- ===== Sensitive scan ===== -->
        <section class="section" id="security">
          <div class="toolbar">
            <button class="btn primary" id="chat-auto-scan">Scan / Resume</button>
            <button class="btn" id="chat-stop" disabled>Pause</button>
            <select class="field" id="chat-batch" title="Maximum new chats scanned per run. Scanning in small batches keeps ChatGPT from rate-limiting your account."><option value="50">50 chats / run</option><option value="100" selected>100 chats / run</option><option value="300">300 chats / run</option><option value="0">All (very slow)</option></select>
            <button class="btn" id="download" disabled>Export report</button>
            <span class="grow"></span>
            <span class="state" id="chat-auto-status">Ready. The script only scans when you click "Scan / Resume"; it never runs in the background.</span>
          </div>
          <div class="pbar"><i id="chat-progressbar"></i></div>
          <div class="area" id="results-area" hidden>
            <div class="metrics">
              <div class="seg" id="sev-pills"></div>
              <div class="scanned"><b id="stat-total">0</b>chats scanned</div>
            </div>
            <div class="filters">
              <input class="search" id="filter" type="search" placeholder="Search title, key type, value…">
              <label class="switch" title="Re-fetches each chat to show full values. Values stay in memory only.">
                <input type="checkbox" id="reveal-all"><span class="track"></span><span>Show full values</span>
              </label>
            </div>
            <div class="selbar">
              <label class="chk"><input type="checkbox" id="sel-all"> Select all shown (<span id="sel-visible">0</span>)</label>
              <span class="muted" id="sel-count">Selected 0</span>
              <span class="grow"></span>
              <button class="btn danger sm" id="delete-selected" disabled>Delete selected</button>
            </div>
            <div class="list" id="results"></div>
          </div>
          <details class="note"><summary>Notes</summary>
            <p>Deleting a chat does not invalidate a leaked key. Revoke or rotate the key first.</p>
            <p>The API rate limit applies to your whole account. The script is deliberately slow (about one request every 1.5 seconds), scans in batches, and stops completely when ChatGPT returns 429.</p>
            <p>Only masked values (first and last 3 characters) are stored by default. "Show full values" re-fetches the chat and keeps values in memory; turning the switch off discards them. Keys are not verified as still valid.</p>
          </details>
        </section>

        <!-- ===== Storage ===== -->
        <section class="section active" id="storage">
          <div class="toolbar">
            <button class="btn primary" id="storage-scan">Sync Library</button>
            <button class="btn" id="storage-stop" disabled>Pause</button>
            <button class="btn" id="storage-export" disabled>Export CSV</button>
            <span class="grow"></span>
            <span class="state" id="storage-status">Ready. Click "Sync Library" to build the index; the script never runs in the background.</span>
          </div>
          <div class="pbar"><i id="storage-progress"></i></div>
          <div class="area" id="storage-results-area" hidden>
            <div class="usage">
              <div class="usage-main">
                <div class="usage-h"><span class="usage-big" id="storage-bytes">—</span><span class="usage-sub">/ <span id="storage-cap">—</span> · <span id="storage-free">—</span> · <span id="storage-total">0</span> files</span>
                  <select class="field plan" id="storage-plan" title="Library storage limit for your plan"><option value="free">Free · 512 MB</option><option value="go">Go · 4 GB</option><option value="plus">Plus / Business · 20 GB</option><option value="ent">Enterprise / Edu · 25 GB</option><option value="pro">Pro · 100 GB</option></select></div>
                <div class="ubar" id="ubar"></div>
                <div class="ulegend" id="ulegend"></div>
              </div>
              <div class="top"><h4>Largest files</h4><div id="utop"></div></div>
              <div class="usage-note" id="usage-note"></div>
            </div>
            <div class="filters">
              <input class="search" id="storage-search" type="search" placeholder="Search file name…">
              <select class="field" id="storage-type"><option value="all">All types</option><option value="image">Images</option><option value="document">Documents</option><option value="spreadsheet">Spreadsheets</option><option value="presentation">Slides</option><option value="archive">Archives</option><option value="media">Audio / Video</option><option value="code">Code</option><option value="other">Other</option></select>
              <select class="field" id="storage-filter"><option value="all">All labels</option><option value="clipboard_paste">Paste / clipboard</option><option value="temporary_name">Temporary name</option><option value="possible_duplicate">Possible duplicate</option><option value="large_file">Large (100 MB+)</option><option value="unknown_size">Unknown size</option><option value="no_recommendation">No label</option></select>
              <select class="field" id="storage-sort"><option value="priority">Priority</option><option value="size_desc">Largest first</option><option value="size_asc">Smallest first</option><option value="newest">Newest</option><option value="oldest">Oldest</option><option value="name">Name A–Z</option></select>
            </div>
            <div class="selbar">
              <span><b id="storage-selected-count">0 selected</b> <span class="muted" id="storage-selected-bytes">0 B</span> · <span class="muted" id="storage-visible-count">0 files</span></span>
              <span class="grow"></span>
              <button class="btn sm ghost" id="storage-select-temp">Select paste / temp</button>
              <button class="btn sm ghost" id="storage-select-visible">Select shown</button>
              <button class="btn sm ghost" id="storage-clear-selection">Clear selection</button>
              <button class="btn danger sm" id="storage-delete-selected" disabled>Delete selected</button>
            </div>
            <div class="thead"><span></span><span></span><span>File name</span><span>Date</span><span class="r">Size</span><span></span></div>
            <div class="tbody" id="storage-list"></div>
          </div>
          <details class="note"><summary>Notes</summary>
            <p>Deleting a file is real and cannot be undone. "Possible duplicate" only compares name and size, so look at the image before deleting. "Paste · guess" is based on generic file names (image.png, Screenshot…).</p>
            <p>The limit follows your plan (detected automatically; Go if it cannot be detected; you can change it): Free 512 MB, Go 4 GB, Plus/Business 20 GB, Enterprise/Edu 25 GB, Pro 100 GB, per OpenAI's help page. It is an estimate: files in Trash do not count, and files with unknown size are not added.</p>
            <p>Previews and download links are kept in memory only, never stored in IndexedDB.</p>
          </details>
        </section>
      </main>

      <div class="modal" id="modal" hidden>
        <div class="dlg" role="dialog" aria-modal="true">
          <h3 id="m-title"></h3>
          <p id="m-body"></p>
          <div class="warn" id="m-warn"></div>
          <div class="dlg-f"><button class="btn" id="m-cancel">Cancel</button><button class="btn danger" id="m-ok">Delete</button></div>
        </div>
      </div>
      <div class="modal" id="viewer" hidden>
        <div class="dlg viewer" role="dialog" aria-modal="true">
          <div class="vhead"><div><h3 id="v-title"></h3><p id="v-meta"></p></div><button class="icon-btn" id="v-close" title="Close" aria-label="Close"></button></div>
          <div class="vstage" id="v-stage"></div>
          <div class="dlg-f"><button class="btn" id="v-open">Open in new tab</button><button class="btn" id="v-download">Download</button><button class="btn danger" id="v-delete">Delete</button></div>
        </div>
      </div>
    </section>
    <button class="fab" id="expand" hidden>Smart Clear <span class="count" id="fab-n">0</span></button>
  `;

  const $ = (id) => root.getElementById(id);
  const engine = globalThis.ChatGPTSmartClearEngine;
  const pl = (n, w) => `${Number(n).toLocaleString('en-US')} ${w}${Number(n) === 1 ? '' : 's'}`;
  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };

  /* ---------- icons (static markup only) ---------- */
  const svg = (inner) => `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${inner}</svg>`;
  const ICON = {
    eye: svg('<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8S1 12 1 12z"/><circle cx="12" cy="12" r="3"/>'),
    eyeOff: svg('<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>'),
    trash: svg('<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>'),
    ext: svg('<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>'),
    minus: svg('<line x1="5" y1="12" x2="19" y2="12"/>'),
    download: svg('<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>'),
    x: svg('<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>'),
  };
  $('close').innerHTML = ICON.minus;
  $('v-close').innerHTML = ICON.x;
  function iconButton(kind, title, onClick, extraClass = '') {
    const b = el('button', `icon-btn ${extraClass}`.trim());
    b.type = 'button'; b.title = title; b.setAttribute('aria-label', title);
    b.innerHTML = ICON[kind];
    if (onClick) b.addEventListener('click', onClick);
    return b;
  }

  /* ---------- theme (follow ChatGPT's own theme, fallback to OS) ---------- */
  function applyTheme() {
    const de = document.documentElement;
    const media = !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
    const dark = de && de.classList.contains('dark') ? true : de && de.classList.contains('light') ? false : media;
    $('panel').dataset.theme = dark ? 'dark' : 'light';
    $('expand').style.cssText = dark ? '--tx:#e7e9ee;--bg:#0f1115' : '--tx:#111827;--bg:#fff';
  }
  applyTheme();
  try { window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme); } catch {}

  /* ---------- confirm dialog ---------- */
  function askConfirm({ title, body, warn, ok = 'Delete', cancel: showCancel = true, danger = true, mono = false }) {
    return new Promise((resolve) => {
      $('m-title').textContent = title;
      $('m-body').textContent = body;
      $('m-warn').textContent = warn || '';
      $('m-warn').hidden = !warn;
      $('m-warn').classList.toggle('mono', mono);
      root.querySelector('#modal .dlg').style.width = mono ? 'min(680px,calc(100% - 32px))' : '';
      $('m-ok').textContent = ok;
      $('m-ok').className = danger ? 'btn danger' : 'btn primary';
      $('m-cancel').hidden = !showCancel;
      $('modal').hidden = false;
      (showCancel ? $('m-cancel') : $('m-ok')).focus();
      const done = (value) => {
        $('modal').hidden = true;
        $('m-ok').onclick = $('m-cancel').onclick = null;
        root.removeEventListener('keydown', onKey);
        resolve(value);
      };
      const onKey = (e) => { if (e.key === 'Escape') done(false); };
      root.addEventListener('keydown', onKey);
      $('m-ok').onclick = () => done(true);
      $('m-cancel').onclick = () => done(false);
    });
  }

  /* ---------- labels ---------- */
  const CAT = {
    private_key: 'Private key (PEM)', crypto_private_key: 'Crypto private key', crypto_private_key_wif: 'BTC secret key (WIF)',
    crypto_seed_phrase: 'Seed phrase', database_credential: 'Database URL',
    openai_or_secret_api_key: 'OpenAI / sk- key', github_token: 'GitHub token', slack_token: 'Slack token',
    telegram_bot_token: 'Telegram bot token', stripe_secret_key: 'Stripe secret key', google_api_key: 'Gemini / Google API key',
    supabase_secret_key: 'Supabase secret key', service_role_credential: 'Service role', bot_token: 'Bot token',
    password: 'Password', api_key: 'API key', access_credential: 'Access secret', bearer_token: 'Bearer token', jwt: 'JWT',
    aws_access_key_id: 'AWS access key ID', generic_credential: 'Credential',
    payment_card_number: 'Payment card number', card_cvv: 'CVV / CVC',
  };
  const catLabel = (c) => CAT[c] || String(c).replace(/_/g, ' ');
  const SEV_LABEL = { critical: 'Critical', high: 'High', review: 'Review', info: 'Info' };
  const TYPE_LABEL = { image: 'Image', document: 'Document', spreadsheet: 'Spreadsheet', presentation: 'Slide', archive: 'Archive', media: 'Media', code: 'Code', other: 'Other', unknown: '—' };
  const sevBadge = (sev, text) => el('span', `badge s-${sev || 'review'}`, text || SEV_LABEL[sev] || sev);

  /* ============================ Sensitive scan ============================ */
  let latestReport = null;
  let sevFilter = 'all';
  let chatLimit = 60;
  let busyDeleting = false;
  let revealBusy = false;
  const chatSelected = new Set();
  const revealed = new Map(); // conversation id -> findings with raw values (memory only)

  function setChatStatus(message, kind = '') {
    const n = $('chat-auto-status');
    n.textContent = message;
    n.title = message;
    n.className = `state ${kind}`;
  }

  function filteredChats() {
    const q = $('filter').value.trim().toLowerCase();
    return (latestReport?.results || []).filter((item) => {
      if (sevFilter !== 'all' && item.maxSeverity !== sevFilter) return false;
      if (!q) return true;
      const rev = revealed.get(item.id);
      const text = [item.title, ...item.findings.map((f) => `${catLabel(f.category)} ${(f.samples || []).map((s) => s.masked).join(' ')}`),
        ...(rev ? rev.flatMap((f) => f.samples.map((s) => s.raw)) : [])].join(' ').toLowerCase();
      return text.includes(q);
    });
  }

  function renderPills() {
    const s = latestReport?.summary || { critical: 0, high: 0, review: 0, info: 0, flaggedConversations: 0 };
    const defs = [['all', 'All', s.flaggedConversations, null], ['critical', 'Critical', s.critical, 'var(--crit)'], ['high', 'High', s.high, 'var(--high)'], ['review', 'Review', s.review, 'var(--rev)'], ['info', 'Info', s.info, 'var(--info)']];
    const bar = $('sev-pills');
    bar.replaceChildren();
    for (const [key, label, n, color] of defs) {
      const b = el('button', sevFilter === key ? 'active' : '');
      b.type = 'button';
      if (color) b.style.setProperty('--c', color);
      b.appendChild(el('span', 'k', label));
      b.appendChild(el('span', 'v', String(n)));
      b.addEventListener('click', () => { sevFilter = key; chatLimit = 60; renderResults(); });
      bar.appendChild(b);
    }
  }

  function appendFindingRows(container, item) {
    const rev = revealed.get(item.id);
    for (const f of item.findings) {
      const label = catLabel(f.category);
      const rf = rev ? rev.find((x) => x.category === f.category) : null;
      const samples = rf && rf.samples.length ? rf.samples : (f.samples?.length ? f.samples : [{ masked: '(rescan to see the masked value)', severity: f.severity }]);
      samples.forEach((s, i) => {
        const row = el('div', 'frow');
        const t = el('span', 'ftype', label);
        if (i === 0 && f.count > 1) t.appendChild(el('em', '', `×${f.count}`));
        t.title = (f.reasons || []).join('\n');
        const v = el('code', `fval${rf ? ' shown' : ''}`, rf ? s.raw : s.masked);
        v.style.setProperty('--c', `var(--${s.severity === 'critical' ? 'crit' : s.severity === 'high' ? 'high' : s.severity === 'review' ? 'rev' : 'info'})`);
        row.append(t, v, sevBadge(s.severity));
        container.appendChild(row);
      });
    }
  }

  function updateSelectionUi(list) {
    const visibleIds = list.map((i) => i.id);
    const selVisible = visibleIds.filter((id) => chatSelected.has(id)).length;
    $('sel-visible').textContent = String(visibleIds.length);
    $('sel-count').textContent = `Selected ${chatSelected.size}`;
    $('sel-all').checked = visibleIds.length > 0 && selVisible === visibleIds.length;
    $('sel-all').indeterminate = selVisible > 0 && selVisible < visibleIds.length;
    $('delete-selected').disabled = busyDeleting || chatSelected.size === 0;
    $('delete-selected').textContent = chatSelected.size ? `Delete selected (${chatSelected.size})` : 'Delete selected';
  }

  function renderResults(skipReveal = false) {
    renderPills();
    const hostList = $('results');
    const scrollTop = hostList.scrollTop;
    hostList.replaceChildren();
    const all = latestReport?.results || [];
    const existing = new Set(all.map((i) => i.id));
    for (const id of [...chatSelected]) if (!existing.has(id)) chatSelected.delete(id);
    for (const id of [...revealed.keys()]) if (!existing.has(id)) revealed.delete(id);
    const list = filteredChats();
    $('tab-n-sec').textContent = String(all.length);
    $('fab-n').textContent = String(all.length);
    $('fab-n').hidden = all.length === 0;
    if (!list.length) {
      hostList.appendChild(el('div', 'empty', all.length ? 'No results match the filter.' : 'No sensitive data found in the scanned chats.'));
      updateSelectionUi(list);
      return;
    }
    for (const item of list.slice(0, chatLimit)) {
      const card = el('article', `conv s-${item.maxSeverity || 'review'}${chatSelected.has(item.id) ? ' sel' : ''}`);
      card.dataset.id = item.id;
      const head = el('div', 'conv-h');
      const cb = el('input'); cb.type = 'checkbox'; cb.checked = chatSelected.has(item.id); cb.setAttribute('aria-label', 'Select chat');
      cb.addEventListener('change', () => { if (cb.checked) chatSelected.add(item.id); else chatSelected.delete(item.id); card.classList.toggle('sel', cb.checked); updateSelectionUi(filteredChats()); });
      const t = el('div', 'conv-t');
      t.appendChild(el('div', 'conv-title', item.title));
      const date = item.updatedAt ? new Date(item.updatedAt).toLocaleString('en-US') : 'Unknown date';
      const total = item.findings.reduce((n, f) => n + f.count, 0);
      t.appendChild(el('div', 'conv-meta', `${pl(item.messageCount, 'message')} · ${date} · ${pl(total, 'finding')}`));
      const acts = el('div', 'acts');
      const isRev = revealed.has(item.id);
      const eye = iconButton(isRev ? 'eyeOff' : 'eye', isRev ? 'Hide value' : 'Show value', () => toggleRevealOne(item.id), isRev ? 'on' : '');
      eye.disabled = revealBusy;
      acts.appendChild(eye);
      if (!String(item.id).startsWith('unknown-')) {
        const link = el('a', 'icon-btn'); link.title = 'Open chat in new tab'; link.innerHTML = ICON.ext;
        link.href = `https://chatgpt.com/c/${encodeURIComponent(item.id)}`; link.target = '_blank'; link.rel = 'noopener noreferrer';
        acts.appendChild(link);
      }
      const del = iconButton('trash', 'Delete this chat', () => deleteChats([item.id]), 'danger');
      del.disabled = busyDeleting;
      acts.appendChild(del);
      head.append(cb, t, sevBadge(item.maxSeverity), acts);
      card.appendChild(head);
      const rows = el('div', 'frows');
      appendFindingRows(rows, item);
      card.appendChild(rows);
      hostList.appendChild(card);
    }
    if (list.length > chatLimit) {
      const more = el('button', 'btn more', `Show more (${list.length - chatLimit} left)`);
      more.addEventListener('click', () => { chatLimit += 60; renderResults(); });
      hostList.appendChild(more);
    }
    hostList.scrollTop = scrollTop;
    updateSelectionUi(list);
    if (!skipReveal && $('reveal-all').checked) ensureRevealed();
  }

  function renderSummary(summary) {
    $('results-area').hidden = false;
    $('stat-total').textContent = String(summary.totalConversations);
    renderResults();
  }

  function applyChatReport(report) {
    latestReport = { generatedAt: new Date().toISOString(), summary: report.summary, results: report.results };
    renderSummary(report.summary);
    $('download').disabled = !report.results.length;
  }

  /* ---- reveal / hide ---- */
  async function toggleRevealOne(id) {
    if (revealBusy) return;
    if (revealed.has(id)) { revealed.delete(id); renderResults(); return; }
    revealBusy = true;
    setChatStatus('Loading full values…', 'run');
    renderResults();
    try {
      revealed.set(id, await engine.revealConversation(id));
      setChatStatus('Values shown. They are kept in memory only.', 'ok');
    } catch (error) {
      setChatStatus(`Could not load values: ${error.message}`, 'error');
    } finally { revealBusy = false; renderResults(); }
  }

  async function ensureRevealed() {
    if (revealBusy || !$('reveal-all').checked) return;
    const targets = filteredChats().slice(0, chatLimit).filter((i) => !revealed.has(i.id));
    if (!targets.length) return;
    revealBusy = true;
    let failed = 0;
    let firstError = '';
    try {
      for (let i = 0; i < targets.length; i += 1) {
        if (!$('reveal-all').checked) break;
        setChatStatus(`Loading full values ${i + 1}/${targets.length}…`, 'run');
        try {
          const found = await engine.revealConversation(targets[i].id);
          if (!$('reveal-all').checked) break; // switched off while loading: discard, never re-add
          revealed.set(targets[i].id, found);
        } catch (error) { failed += 1; firstError = firstError || String(error?.message || error); if (error.rateLimited) break; }
        if (i % 3 === 2) renderResults(true);
      }
      if ($('reveal-all').checked) setChatStatus(failed ? `Values shown; ${pl(failed, 'chat')} could not be loaded (${firstError}).` : 'Values shown. They are kept in memory only.', failed ? 'error' : 'ok');
    } finally { revealBusy = false; renderResults(true); }
  }

  $('reveal-all').addEventListener('change', () => {
    if ($('reveal-all').checked) ensureRevealed();
    else { revealed.clear(); renderResults(); setChatStatus('Values hidden and cleared from memory.', 'ok'); }
  });

  /* ---- delete ---- */
  async function deleteChats(ids) {
    if (!ids.length || busyDeleting) return;
    const ok = await askConfirm({
      title: `Delete ${pl(ids.length, 'conversation')}?`,
      body: 'The chats will be hidden from your ChatGPT account.',
      warn: 'Deleting a chat does NOT invalidate a leaked key or token. Revoke or rotate it first.',
      ok: `Delete ${pl(ids.length, 'chat')}`,
    });
    if (!ok) return;
    busyDeleting = true;
    renderResults();
    setChatStatus(`Deleting 0/${ids.length}…`, 'run');
    try {
      const r = await engine.deleteConversations(ids, (p) => setChatStatus(`Deleting ${p.index}/${p.total} · done ${p.done} · failed ${p.failed}`, 'run'));
      for (const id of r.done) { chatSelected.delete(id); revealed.delete(id); }
      busyDeleting = false;
      await loadChatApiResults();
      setChatStatus(`Deleted ${pl(r.done.length, 'chat')}${r.failed.length ? ` · ${r.failed.length} failed (${r.failed[0].error})` : ''}.`, r.failed.length ? 'error' : 'ok');
    } catch (error) {
      busyDeleting = false;
      renderResults();
      setChatStatus(`Could not delete: ${error.message}`, 'error');
    }
  }

  async function loadChatApiResults() {
    if (!engine) return;
    try {
      const report = await engine.loadChatReport();
      applyChatReport(report);
      const st = report.state || {};
      if (st.message) setChatStatus(st.message, st.status === 'complete' ? 'ok' : st.status === 'running' ? 'run' : st.status === 'error' ? 'error' : '');
      $('chat-stop').disabled = st.status !== 'running';
    } catch (error) {
      setChatStatus(`Could not load saved results: ${error.message}`, 'error');
    }
  }

  $('download').addEventListener('click', () => {
    if (!latestReport) return;
    const blob = new Blob([JSON.stringify(latestReport, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = `chatgpt-smart-clear-redacted-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  $('filter').addEventListener('input', () => { chatLimit = 60; renderResults(); });
  $('sel-all').addEventListener('change', (e) => {
    for (const i of filteredChats()) { if (e.target.checked) chatSelected.add(i.id); else chatSelected.delete(i.id); }
    renderResults();
  });
  $('delete-selected').addEventListener('click', () => deleteChats([...chatSelected]));

  try { const saved = localStorage.getItem('smartclear.batch'); if (saved && [...$('chat-batch').options].some((o) => o.value === saved)) $('chat-batch').value = saved; } catch {}
  $('chat-batch').addEventListener('change', () => { try { localStorage.setItem('smartclear.batch', $('chat-batch').value); } catch {} });

  $('chat-auto-scan').addEventListener('click', async () => {
    if (!engine) return setChatStatus('Engine unavailable. Update the userscript.', 'error');
    $('chat-auto-scan').disabled = true;
    $('chat-stop').disabled = false;
    setChatStatus('Resuming scan from checkpoint…', 'run');
    try {
      const report = await engine.startChatSync({ force: false, limit: Number($('chat-batch').value) || 0 });
      applyChatReport(report);
      const st = report.state || {};
      if (st.status === 'paused' || st.status === 'error' || st.status === 'partial') setChatStatus(st.message || 'Stopped.', st.rateLimitedUntil && st.rateLimitedUntil > Date.now() ? 'error' : '');
      else setChatStatus(`Done. ${pl(report.summary.totalConversations, 'chat')} scanned · ${report.summary.flaggedConversations} flagged.`, 'ok');
    } catch (error) {
      setChatStatus(`Scan failed: ${error.message}`, 'error');
    } finally { $('chat-auto-scan').disabled = false; $('chat-stop').disabled = true; }
  });
  $('chat-stop').addEventListener('click', async () => { await engine?.stopChatSync(); $('chat-stop').disabled = true; });

  let reloadTimer = 0;
  window.addEventListener('smartclear:chat-progress', (event) => {
    const st = event.detail || {};
    if (!busyDeleting && !revealBusy) setChatStatus(st.message || `Scan ${st.status || ''}…`, st.status === 'running' ? 'run' : st.status === 'complete' ? 'ok' : st.status === 'error' ? 'error' : '');
    $('chat-stop').disabled = st.status !== 'running';
    $('chat-auto-scan').disabled = st.status === 'running';
    $('chat-progressbar').style.width = st.status === 'running' ? `${Math.min(95, 8 + (Number(st.pages) || 0) * 6)}%` : '100%';
    if (st.status === 'running' && !reloadTimer && !busyDeleting) {
      reloadTimer = setTimeout(async () => {
        reloadTimer = 0;
        try { applyChatReport(await engine.loadChatReport()); } catch {}
      }, 3000);
    }
  });
  window.addEventListener('smartclear:chat-report', (event) => { if (event.detail) applyChatReport(event.detail); });
  loadChatApiResults();

  /* ================================ Storage ================================ */
  let storageBusy = false;
  let storageReport = null;
  let storageLimit = 150;
  let storageDeleting = false;
  let viewerItem = null;
  const storageSelected = new Set();

  const setStorageStatus = (message, kind = '') => { const n = $('storage-status'); n.textContent = message; n.title = message; n.className = `state ${kind}`; };
  const updateStorageButtons = () => {
    $('storage-scan').disabled = storageBusy;
    $('storage-stop').disabled = !storageBusy;
    $('storage-export').disabled = !storageReport || !storageReport.items.length;
  };
  const LABEL = {
    clipboard_paste: (item) => item.source === 'clipboard' ? ['Paste · confirmed', 'high'] : ['Paste · guess', 'review'],
    temporary_name: () => ['Temp name', 'high'],
    possible_duplicate: () => ['Possible duplicate', 'review'],
    large_file: () => ['Large file', 'review'],
  };

  function updateStorageSelectionCount() {
    const selected = storageReport?.items?.filter((item) => storageSelected.has(item.id)) || [];
    const bytes = selected.reduce((sum, item) => sum + (Number(item.size) || 0), 0);
    $('storage-selected-count').textContent = `${selected.length.toLocaleString('en-US')} selected`;
    $('storage-selected-bytes').textContent = libraryCore.formatBytes(bytes);
    $('storage-delete-selected').disabled = storageDeleting || selected.length === 0;
    $('storage-delete-selected').textContent = selected.length ? `Delete selected (${selected.length})` : 'Delete selected';
  }

  function storageRows() {
    const query = $('storage-search').value.trim().toLowerCase();
    const filter = $('storage-filter').value;
    const type = $('storage-type').value;
    const sort = $('storage-sort').value;
    const priority = (item) => item.source === 'clipboard' ? 0 : item.source === 'clipboard_candidate' ? 1 : item.recommendations.some((r) => r.code === 'temporary_name') ? 2 : item.duplicateGroup ? 3 : 4;
    return storageReport.items.filter((item) => {
      if (query && !item.name.toLowerCase().includes(query)) return false;
      if (type !== 'all' && item.type !== type) return false;
      if (filter === 'unknown_size') return item.size == null;
      if (filter === 'no_recommendation') return item.recommendations.length === 0;
      if (filter !== 'all') return item.recommendations.some((r) => r.code === filter);
      return true;
    }).sort((a, b) => {
      if (sort === 'size_desc') return (b.size ?? -1) - (a.size ?? -1);
      if (sort === 'size_asc') return (a.size ?? Number.MAX_SAFE_INTEGER) - (b.size ?? Number.MAX_SAFE_INTEGER);
      if (sort === 'newest') return String(b.updated || b.created || '').localeCompare(String(a.updated || a.created || ''));
      if (sort === 'oldest') return String(a.updated || a.created || '').localeCompare(String(b.updated || b.created || ''));
      if (sort === 'name') return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
      return priority(a) - priority(b) || (b.size ?? -1) - (a.size ?? -1) || a.name.localeCompare(b.name);
    });
  }

  /* ---- lazy image thumbnails (max 3 concurrent, only rows scrolled into view) ---- */
  let thumbObserver = null;
  const thumbQueue = [];
  let thumbActive = 0;
  const extOf = (name) => ((String(name).match(/\.([a-z0-9]{1,5})$/i) || [])[1] || '').toUpperCase();

  let thumbOk = 0;
  let thumbFail = 0;
  let thumbHinted = false;
  function pumpThumbs() {
    const net = engine.getNetStatus();
    if (net.cooldownUntil > Date.now() && thumbQueue.length) {
      const left = net.cooldownUntil - Date.now();
      thumbQueue.length = 0;
      if (!thumbHinted) {
        thumbHinted = true;
        setStorageStatus(`ChatGPT is rate limiting requests: previews paused for about ${Math.ceil(left / 1000)} seconds.`, 'error');
        setTimeout(() => { thumbHinted = false; renderStorageList(); }, left + 500);
      }
      return;
    }
    while (thumbActive < 2 && thumbQueue.length) {
      const { node, item } = thumbQueue.shift();
      if (!node.isConnected) continue;
      thumbActive += 1;
      engine.getImagePreview(item).then((url) => {
        if (!url) {
          if (engine.getNetStatus().cooldownUntil > Date.now()) return; // paused by rate limit, not a failure
          thumbFail += 1;
          if (!thumbHinted && thumbFail >= 3 && thumbOk === 0) { thumbHinted = true; setStorageStatus('Could not load previews.', 'error'); }
          return;
        }
        thumbOk += 1;
        if (!node.isConnected) return;
        const img = document.createElement('img');
        img.alt = ''; img.decoding = 'async';
        img.addEventListener('error', () => { img.remove(); node.classList.remove('has-img'); node.textContent = extOf(item.name); });
        img.src = url;
        node.replaceChildren(img);
        node.classList.add('has-img');
      }).catch(() => {}).finally(() => { thumbActive -= 1; pumpThumbs(); });
    }
  }

  function renderStorageList() {
    const hostList = $('storage-list');
    hostList.replaceChildren();
    thumbQueue.length = 0;
    if (thumbObserver) thumbObserver.disconnect();
    thumbObserver = 'IntersectionObserver' in window
      ? new IntersectionObserver((entries) => {
        for (const e of entries) {
          if (!e.isIntersecting) continue;
          thumbObserver.unobserve(e.target);
          if (e.target.__item) thumbQueue.push({ node: e.target, item: e.target.__item });
        }
        pumpThumbs();
      }, { root: hostList, rootMargin: '240px' })
      : null;
    if (!storageReport) return;
    const rows = storageRows();
    $('storage-visible-count').textContent = pl(rows.length, 'file');
    if (!rows.length) hostList.appendChild(el('div', 'empty', 'No files match the filter.'));
    for (const item of rows.slice(0, storageLimit)) {
      const row = el('div', `trow${storageSelected.has(item.id) ? ' sel' : ''}`);
      row.dataset.id = item.id;
      const cb = el('input'); cb.type = 'checkbox'; cb.checked = storageSelected.has(item.id); cb.setAttribute('aria-label', 'Select file');
      cb.addEventListener('change', () => { if (cb.checked) storageSelected.add(item.id); else storageSelected.delete(item.id); row.classList.toggle('sel', cb.checked); updateStorageSelectionCount(); });
      const thumb = el('div', 'thumb', extOf(item.name));
      thumb.title = 'Xem';
      thumb.addEventListener('click', () => openViewer(item));
      if (item.type === 'image') {
        thumb.__item = item;
        if (thumbObserver) thumbObserver.observe(thumb); else thumbQueue.push({ node: thumb, item });
      }
      const name = el('div', 'fname', item.name); name.title = item.name;
      const nameCell = el('div', 'namecell');
      const labels = el('div', 'labels');
      for (const r of item.recommendations) {
        const make = LABEL[r.code]; if (!make) continue;
        const [text, sev] = make(item);
        const b = sevBadge(sev, text); b.title = r.reason; labels.appendChild(b);
      }
      const when = item.updated || item.created;
      const d = when ? new Date(when) : null;
      const acts = el('div', 'acts');
      acts.appendChild(iconButton('eye', 'Xem', () => openViewer(item)));
      acts.appendChild(iconButton('download', 'Download', () => downloadOne(item)));
      const del = iconButton('trash', 'Delete this file', () => deleteFilesUi([item]), 'danger');
      del.disabled = storageDeleting;
      acts.appendChild(del);
      nameCell.append(name, labels);
      row.append(cb, thumb, nameCell,
        el('div', 'dim', d && !Number.isNaN(d.getTime()) ? d.toLocaleDateString('en-US') : '—'),
        el('div', 'r', libraryCore.formatBytes(item.size)), acts);
      hostList.appendChild(row);
    }
    if (rows.length > storageLimit) {
      const more = el('button', 'btn more', `Show more (${rows.length - storageLimit} left)`);
      more.style.margin = '12px auto'; more.style.display = 'block';
      more.addEventListener('click', () => { storageLimit += 150; renderStorageList(); });
      hostList.appendChild(more);
    }
    pumpThumbs();
    updateStorageSelectionCount();
  }

  function renderUsage() {
    const items = storageReport.items;
    const groups = new Map();
    let known = 0; let unknown = 0;
    for (const item of items) {
      const t = item.type && TYPE_LABEL[item.type] ? item.type : 'other';
      const g = groups.get(t) || { type: t, bytes: 0, count: 0 };
      g.count += 1;
      if (item.size == null) unknown += 1; else { g.bytes += Number(item.size) || 0; known += Number(item.size) || 0; }
      groups.set(t, g);
    }
    const list = [...groups.values()].sort((a, b) => b.bytes - a.bytes || b.count - a.count);
    const cap = PLAN_BYTES[$('storage-plan').value] || PLAN_BYTES.go;
    const free = Math.max(0, cap - known);
    const total = Math.max(cap, known) || 1;
    $('storage-cap').textContent = libraryCore.formatBytes(cap);
    $('storage-free').textContent = known > cap ? `over by ${libraryCore.formatBytes(known - cap)}` : `${libraryCore.formatBytes(free)} free`;
    $('ubar').classList.toggle('over', known > cap);
    const active = $('storage-type').value;
    const bar = $('ubar'); const legend = $('ulegend');
    bar.replaceChildren(); legend.replaceChildren();
    bar.classList.toggle('filtered', active !== 'all');
    const pick = (t) => { $('storage-type').value = active === t ? 'all' : t; storageLimit = 150; renderStorageList(); renderUsage(); };
    for (const g of list) {
      const pct = known ? g.bytes / known * 100 : 0;
      const label = TYPE_LABEL[g.type] === 'Media' ? 'Audio / Video' : TYPE_LABEL[g.type];
      const seg = el('i', active === g.type ? 'on' : '');
      seg.className = `t-${g.type}${active === g.type ? ' on' : ''}`;
      seg.style.flex = `${Math.max(g.bytes, total * 0.004)} 1 0`;
      seg.title = `${label}: ${libraryCore.formatBytes(g.bytes)} (${pct.toFixed(1)}%)`;
      seg.addEventListener('click', () => pick(g.type));
      bar.appendChild(seg);
      const b = el('button', `lg t-${g.type}${active === g.type ? ' on' : ''}`);
      b.type = 'button';
      b.title = `Filter: ${label}`;
      b.appendChild(el('span', 'dot'));
      const tx = el('span', 'tx');
      tx.appendChild(el('span', 'nm', label));
      tx.appendChild(el('span', 'sz', `${libraryCore.formatBytes(g.bytes)} · ${pct >= 1 ? `${Math.round(pct)}%` : pct >= 0.1 ? `${pct.toFixed(1)}%` : '<0.1%'} · ${pl(g.count, 'file')}`));
      b.appendChild(tx);
      b.addEventListener('click', () => pick(g.type));
      legend.appendChild(b);
    }
    if (free > 0) {
      const fs = el('i', 'free'); fs.style.flex = `${free} 1 0`; fs.title = `Free: ${libraryCore.formatBytes(free)}`;
      bar.appendChild(fs);
    }
    const fl = el('div', 'lg free');
    fl.appendChild(el('span', 'dot'));
    const ftx = el('span', 'tx');
    ftx.appendChild(el('span', 'nm', 'Free'));
    ftx.appendChild(el('span', 'sz', `${libraryCore.formatBytes(free)} · ${cap ? (free / cap * 100 >= 1 ? Math.round(free / cap * 100) : (free / cap * 100).toFixed(1)) : 0}% of limit`));
    fl.appendChild(ftx);
    legend.appendChild(fl);
    const top = $('utop'); top.replaceChildren();
    const largest = items.filter((i) => i.size != null).sort((a, b) => b.size - a.size).slice(0, 5);
    for (const item of largest) {
      const b = el('button', 'topitem'); b.type = 'button'; b.title = item.name;
      b.append(el('span', 'tn', item.name), el('span', 'ts', libraryCore.formatBytes(item.size)));
      b.addEventListener('click', () => openViewer(item));
      top.appendChild(b);
    }
    const dup = storageReport.summary.duplicateGroups || 0;
    const paste = storageReport.summary.clipboardCandidates ?? 0;
    $('usage-note').textContent = [
      dup ? `${pl(dup, 'possible duplicate group')}` : '',
      paste ? `${pl(paste, 'pasted image')}` : '',
      unknown ? `${pl(unknown, 'file')} with unknown size (not counted)` : '',
    ].filter(Boolean).join(' · ');
  }

  function renderStorageSummary() {
    $('storage-results-area').hidden = false;
    $('storage-total').textContent = storageReport.summary.totalFiles.toLocaleString('en-US');
    $('storage-bytes').textContent = libraryCore.formatBytes(storageReport.summary.knownBytes);
    $('tab-n-sto').textContent = storageReport.summary.totalFiles.toLocaleString('en-US');
    renderUsage();
    renderStorageList();
    updateStorageButtons();
  }

  async function refreshStorageFromDb() {
    if (!engine) return;
    const loaded = await engine.loadFileReport();
    if (!loaded.report.items.length) return;
    storageReport = loaded.report;
    renderStorageSummary();
    const st = loaded.state || {};
    if (st.message) setStorageStatus(st.message, st.status === 'complete' ? 'ok' : '');
  }

  async function runStorageScan() {
    if (storageBusy) return;
    if (!engine) return setStorageStatus('Engine unavailable. Reinstall the userscript.', 'error');
    storageBusy = true;
    updateStorageButtons();
    setStorageStatus('Resuming Library sync from checkpoint…', 'run');
    autoPlan(true);
    try {
      const report = await engine.startFileSync({ force: false });
      storageReport = report;
      renderStorageSummary();
      $('storage-progress').style.width = '100%';
      const state = await engine.getFileState();
      if (state.status === 'paused' || state.status === 'error') { setStorageStatus(state.message || 'Stopped.', 'error'); return; }
      const coverage = state.coverage || 'unknown';
      setStorageStatus(`Indexed ${pl(report.summary.totalFiles, 'file')} · ${libraryCore.formatBytes(report.summary.knownBytes)} · coverage: ${coverage}. No files were changed.`, coverage.includes('unknown') || coverage.includes('incomplete') ? '' : 'ok');
    } catch (error) {
      setStorageStatus(`Sync failed: ${error.message}. Checkpoint kept.`, 'error');
    } finally { storageBusy = false; updateStorageButtons(); }
  }

  function exportStorageCsv() {
    if (!storageReport) return;
    const rows = [['name', 'size_bytes', 'type', 'source', 'recommendations', 'selected']];
    for (const item of storageReport.items) {
      rows.push([item.name, item.size ?? '', item.type, item.source, item.recommendations.map((r) => `${r.code}:${r.severity}`).join('; '), storageSelected.has(item.id) ? 'yes' : 'no']);
    }
    const csv = rows.map((row) => row.map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`).join(',')).join('\r\n');
    const blob = new Blob([`﻿${csv}`], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = `chatgpt-library-inventory-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // Plan: the user's manual choice wins; otherwise the detected plan; otherwise Go.
  const GB = 1024 ** 3;
  const PLAN_BYTES = { free: 512 * 1024 ** 2, go: 4 * GB, plus: 20 * GB, ent: 25 * GB, pro: 100 * GB };
  const PLAN_NAME = { free: 'Free', go: 'Go', plus: 'Plus / Business', ent: 'Enterprise / Edu', pro: 'Pro' };
  let planChosen = false;
  try { const sp = localStorage.getItem('smartclear.plan'); if (sp && PLAN_BYTES[sp]) { $('storage-plan').value = sp; planChosen = true; } } catch {}
  if (!planChosen) $('storage-plan').value = 'go';
  $('storage-plan').addEventListener('change', () => {
    planChosen = true;
    $('storage-plan').title = 'Library storage limit for your plan (set by you)';
    try { localStorage.setItem('smartclear.plan', $('storage-plan').value); } catch {}
    if (storageReport) renderUsage();
  });
  async function autoPlan(deep = false) {
    if (planChosen || !engine) return;
    try {
      const plan = await engine.detectPlan({ deep });
      if (plan && PLAN_BYTES[plan] && !planChosen) {
        $('storage-plan').value = plan;
        $('storage-plan').title = `Library storage limit: ${PLAN_NAME[plan]} plan (detected)`;
        if (storageReport) renderUsage();
      }
    } catch {}
  }
  autoPlan();
  $('storage-scan').addEventListener('click', runStorageScan);
  $('storage-stop').addEventListener('click', async () => { await engine?.stopFileSync(); setStorageStatus('Pausing; checkpoint saved.'); });
  for (const id of ['storage-search', 'storage-filter', 'storage-type', 'storage-sort']) {
    $(id).addEventListener(id === 'storage-search' ? 'input' : 'change', () => { storageLimit = 150; renderStorageList(); if (storageReport) renderUsage(); });
  }
  $('storage-select-temp').addEventListener('click', () => {
    if (!storageReport) return;
    for (const item of storageReport.items) {
      if (item.source === 'clipboard' || item.source === 'clipboard_candidate' || item.recommendations.some((r) => r.code === 'temporary_name')) storageSelected.add(item.id);
    }
    renderStorageList();
  });
  $('storage-select-visible').addEventListener('click', () => { if (!storageReport) return; for (const item of storageRows()) storageSelected.add(item.id); renderStorageList(); });
  $('storage-clear-selection').addEventListener('click', () => { storageSelected.clear(); renderStorageList(); });
  $('storage-export').addEventListener('click', exportStorageCsv);
  window.addEventListener('smartclear:file-progress', (event) => {
    const st = event.detail || {};
    const pct = st.total && st.found ? Math.min(98, Math.round(st.found / st.total * 100)) : Math.min(95, (Number(st.pages) || 0) * 2);
    $('storage-progress').style.width = `${pct}%`;
    setStorageStatus(st.message || `Library ${st.status || 'running'} · ${st.found || 0} files · page ${st.pages || 0}.`, st.status === 'complete' ? 'ok' : st.status === 'running' ? 'run' : st.status === 'error' ? 'error' : '');
    $('storage-stop').disabled = st.status !== 'running';
    $('storage-scan').disabled = st.status === 'running';
  });
  window.addEventListener('smartclear:file-report', (event) => {
    if (!event.detail?.report) return;
    storageReport = event.detail.report;
    renderStorageSummary();
    $('storage-progress').style.width = '100%';
  });
  refreshStorageFromDb().catch(() => {});

  async function downloadOne(item) {
    setStorageStatus(`Preparing download of ${item.name}…`, 'run');
    try {
      await engine.downloadFile(item);
      setStorageStatus(`Download started: ${item.name}`, 'ok');
    } catch (error) {
      setStorageStatus(`Could not download ${item.name}: ${error.message}`, 'error');
      await askConfirm({ title: 'Could not download file', body: item.name, warn: error.message, ok: 'Close', cancel: false, danger: false });
    }
  }

  async function openViewer(item) {
    viewerItem = item;
    $('v-title').textContent = item.name;
    const when = item.updated || item.created;
    const d = when ? new Date(when) : null;
    $('v-meta').textContent = [TYPE_LABEL[item.type] || '—', libraryCore.formatBytes(item.size), d && !Number.isNaN(d.getTime()) ? d.toLocaleDateString('en-US') : null].filter(Boolean).join(' · ');
    const stage = $('v-stage');
    stage.replaceChildren();
    $('viewer').hidden = false;
    if (item.type !== 'image') {
      stage.textContent = 'No preview for this file type. Use "Open in new tab" or "Download".';
      return;
    }
    stage.textContent = 'Loading image…';
    try {
      const url = await engine.getFullImage(item);
      if (viewerItem !== item) return;
      const img = document.createElement('img');
      img.alt = item.name;
      img.addEventListener('error', () => { if (viewerItem === item) stage.textContent = 'Could not display this image. Try "Download".'; });
      img.src = url;
      stage.replaceChildren(img);
    } catch (error) {
      if (viewerItem === item) stage.textContent = `Could not load image: ${error.message}`;
    }
  }
  function closeViewer() { viewerItem = null; $('viewer').hidden = true; $('v-stage').replaceChildren(); }
  $('v-close').addEventListener('click', closeViewer);
  $('viewer').addEventListener('click', (e) => { if (e.target === $('viewer')) closeViewer(); });
  root.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('viewer').hidden && $('modal').hidden) closeViewer(); });
  $('v-download').addEventListener('click', () => { if (viewerItem) downloadOne(viewerItem); });
  $('v-open').addEventListener('click', async () => {
    if (!viewerItem) return;
    try { await engine.openFile(viewerItem); } catch (error) { setStorageStatus(`Could not open file: ${error.message}`, 'error'); }
  });
  $('v-delete').addEventListener('click', () => { const it = viewerItem; closeViewer(); if (it) deleteFilesUi([it]); });

  async function deleteFilesUi(items) {
    if (!items.length || storageDeleting) return;
    const bytes = items.reduce((sum, i) => sum + (Number(i.size) || 0), 0);
    const ok = await askConfirm({
      title: `Delete ${pl(items.length, 'file')} from ChatGPT?`,
      body: items.length === 1 ? items[0].name : `${pl(items.length, 'file')} · ${libraryCore.formatBytes(bytes)}`,
      warn: 'This cannot be undone. The files will be removed from your Library. Download them first if you need a copy.',
      ok: `Delete ${pl(items.length, 'file')}`,
    });
    if (!ok) return;
    storageDeleting = true;
    renderStorageList();
    setStorageStatus(`Deleting 0/${items.length}…`, 'run');
    try {
      const r = await engine.deleteFiles(items, (p) => setStorageStatus(`Deleting ${p.index}/${p.total} · done ${p.done} · failed ${p.failed}`, 'run'));
      for (const id of [...r.done, ...r.gone]) storageSelected.delete(id);
      storageDeleting = false;
      renderStorageList();
      if (storageReport) { try { const loaded = await engine.loadFileReport(); if (loaded.report.items.length || !storageReport.items.length) { storageReport = loaded.report; renderStorageSummary(); } } catch {} }
      const ok = r.done.length + r.gone.length;
      const gonePart = r.gone.length ? ` (${pl(r.gone.length, 'file')} already gone from ChatGPT; only removed from the list)` : '';
      if (r.failed.length || r.stopped) {
        setStorageStatus(`Deleted ${pl(ok, 'file')}${gonePart} · ${r.failed.length} failed${r.stopped ? ' · stopped' : ''}.`, 'error');
        const lines = r.failed.slice(0, 8).map((f) => `${f.name}\n   ${f.error}`);
        if (r.failed.length > 8) lines.push(`… and ${r.failed.length - 8} more`);
        if (r.stopped) lines.push(r.stopped);
        await askConfirm({
          title: r.failed.length ? `${pl(r.failed.length, 'file')} could not be deleted` : 'Deletion stopped',
          body: r.failed.length ? 'These files are still in your Library.' : `Deleted ${pl(ok, 'file')}.`,
          warn: lines.join('\n'),
          ok: 'Close', cancel: false, danger: false, mono: true,
        });
      } else {
        setStorageStatus(`Deleted ${pl(ok, 'file')}${gonePart}.`, 'ok');
      }
    } catch (error) {
      storageDeleting = false;
      renderStorageList();
      setStorageStatus(`Could not delete: ${error.message}`, 'error');
    }
  }
  $('storage-delete-selected').addEventListener('click', () => {
    if (!storageReport) return;
    deleteFilesUi(storageReport.items.filter((i) => storageSelected.has(i.id)));
  });

  /* ================================= shell ================================= */
  for (const tab of root.querySelectorAll('[data-tab]')) {
    tab.addEventListener('click', () => {
      for (const item of root.querySelectorAll('[data-tab]')) item.classList.toggle('active', item === tab);
      for (const section of root.querySelectorAll('.section')) section.classList.toggle('active', section.id === tab.dataset.tab);
    });
  }
  $('close').addEventListener('click', () => {
    // Collapsing also forgets any revealed secrets.
    if ($('reveal-all').checked) { $('reveal-all').checked = false; }
    revealed.clear();
    renderResults();
    $('panel').style.display = 'none'; $('expand').hidden = false;
  });
  $('expand').addEventListener('click', () => { $('panel').style.display = 'flex'; $('expand').hidden = true; });
  // Default state: collapsed. Only the small launcher button is visible until the user opens the dashboard.
  $('panel').style.display = 'none';
  $('expand').hidden = false;

  const attach = () => { if (!host.isConnected && document.documentElement) document.documentElement.appendChild(host); };
  const attachObserver = () => {
    if (!document.documentElement) return false;
    attach();
    new MutationObserver(attach).observe(document.documentElement, { childList: true });
    try { new MutationObserver(applyTheme).observe(document.documentElement, { attributes: true, attributeFilter: ['class'] }); } catch {}
    applyTheme();
    return true;
  };
  if (!attachObserver()) {
    const docObserver = new MutationObserver(() => { if (attachObserver()) docObserver.disconnect(); });
    docObserver.observe(document, { childList: true, subtree: true });
  }
  window.addEventListener('pageshow', attach);
  window.addEventListener('popstate', attach);
  document.addEventListener('visibilitychange', attach);
  const attachTimer = window.setInterval(attach, 1500);
  window.addEventListener('pagehide', () => window.clearInterval(attachTimer), { once: true });
})();
