"use strict";
var SecNoteSecretDetector = (() => {
  function shannonEntropy(value) {
    if (value.length === 0) return 0;
    const freq = {};
    for (const ch of value) freq[ch] = (freq[ch] ?? 0) + 1;
    let h = 0;
    const n = value.length;
    for (const count of Object.values(freq)) {
      const p = count / n;
      h -= p * Math.log2(p);
    }
    return h;
  }
  function maskSecret(value) {
    const KNOWN_PREFIXES = [
      "sk-proj-",
      "sk-ant-",
      "sk-",
      "ghp_",
      "gho_",
      "ghu_",
      "ghs_",
      "ghr_",
      "glpat-",
      "npm_",
      "dckr_pat_",
      "sk_live_",
      "rk_live_",
      "whsec_",
      "AKIA",
      "ASIA"
    ];
    const prefix = KNOWN_PREFIXES.find((p) => value.startsWith(p));
    const stem = prefix ? value.slice(prefix.length) : value;
    const tail = stem.slice(-4);
    const stars = "****";
    if (prefix) return `${prefix}${stars}${tail}`;
    const len = value.length;
    if (len <= 8) return value[0] + "\u2022\u2022\u2022\u2022" + value[len - 1];
    if (len <= 20) return value.slice(0, 3) + "\u2022\u2022\u2022\u2022\u2022\u2022" + value.slice(-2);
    return value.slice(0, 4) + "\u2022\u2022\u2022\u2022\u2022\u2022" + value.slice(-4);
  }
  var PLACEHOLDER_WORDS = /* @__PURE__ */ new Set([
    "changeme",
    "change_me",
    "change-me",
    "your_api_key",
    "your-api-key",
    "yourapikey",
    "api_key_here",
    "token_here",
    "your_token",
    "your-token",
    "password",
    "password123",
    "p@ssword",
    "p@ssw0rd",
    "example",
    "sample",
    "dummy",
    "fake",
    "test",
    "todo",
    "null",
    "undefined",
    "none",
    "empty",
    "xxxxx",
    "*****",
    "aaaaa",
    "secret",
    "mysecret",
    "thesecret",
    "admin",
    "guest",
    "user"
  ]);
  var PLACEHOLDER_PATTERNS = [
    /^<[^>]+>$/,
    // <SECRET>
    /^\{\{[^}]+\}\}$/,
    // {{ secret }}
    /^\$\{[A-Z_]+\}$/,
    // ${SECRET}
    /^process\.env\./,
    // process.env.SECRET
    /^env\.[A-Z_]+$/i,
    // env.SECRET
    /^\[.*\]$/,
    // [placeholder]
    /^your[_-]/i,
    // your_xxx
    /^insert[_-]/i,
    // insert_xxx
    /^replace[_-]/i,
    // replace_xxx
    /^__[A-Z_]+__$/,
    // __SECRET__
    /^@[A-Z_]+@$/,
    // @SECRET@
    /^([*\u2022\u25CF\u00B7x#_.-])\1{3,}$/i,
    // ********, ••••, xxxx: a masked value
    /^0{6,}$/,
    // 000000...
    /^1{4,}$/,
    // 1111...
    /^123+$/,
    // 123, 1234, ...
    /^abc(?:123)?$/i,
    // abc / abc123 placeholders
    /^(https?|ftp):\/\/$/
    // bare scheme
  ];
  var UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  var SHA_RE = /^[0-9a-f]{40,64}$/i;
  var PUB_KEY_RE = /-----BEGIN PUBLIC KEY-----/;
  var LOCALHOST_RE = /^(localhost|127\.0\.0\.1|0\.0\.0\.0|::1)(:\d+)?$/i;
  var EXAMPLE_DOMAIN_RE = /\.(example|test|localhost|invalid)\b/i;
  function isPlaceholder(value) {
    const lower = value.toLowerCase().trim();
    if (PLACEHOLDER_WORDS.has(lower)) return true;
    for (const re of PLACEHOLDER_PATTERNS) if (re.test(value)) return true;
    if (!value.includes("://")) {
      if (LOCALHOST_RE.test(value)) return true;
      if (EXAMPLE_DOMAIN_RE.test(value)) return true;
    }
    if (PUB_KEY_RE.test(value)) return true;
    return false;
  }
  function isUuidOrHash(value, keyName) {
    const sensitiveKey = /token|secret|password|passwd|pwd|key|bearer|magic/i.test(keyName);
    if (sensitiveKey) return false;
    if (UUID_RE.test(value)) return true;
    if (SHA_RE.test(value)) return true;
    return false;
  }
  function hasMixedClasses(v) {
    const hasUpper = /[A-Z]/.test(v);
    const hasLower = /[a-z]/.test(v);
    const hasDigit = /[0-9]/.test(v);
    const hasSymbol = /[^A-Za-z0-9]/.test(v);
    return [hasUpper, hasLower, hasDigit, hasSymbol].filter(Boolean).length >= 3;
  }
  function characterClassCount(v) {
    const hasUpper = /\p{Lu}/u.test(v);
    const hasLower = /\p{Ll}/u.test(v);
    const hasLetter = /\p{L}/u.test(v);
    const hasDigit = /\p{N}/u.test(v);
    const hasSymbol = /[^\p{L}\p{N}]/u.test(v);
    return [
      hasUpper || hasLetter && !hasLower,
      hasLower,
      hasDigit,
      hasSymbol
    ].filter(Boolean).length;
  }
  function hasLetterAndDigit(v) {
    return /\p{L}/u.test(v) && /\p{N}/u.test(v);
  }
  // Ordinary text that entropy and character classes mistake for a secret: addresses, links,
  // hosts, paths, file names, versions, dates, handles, public crypto addresses.
  var EMAIL_RE = /^(?:mailto:)?[\p{L}\p{N}._%+-]+@(?:[\p{L}\p{N}-]+\.)+\p{L}{2,}$/u;
  var URLISH_RE = /^(?:[a-z][a-z0-9+.-]*:\/\/|www\.|\/\/)/i;
  var HOSTNAME_RE = /^(?:[\p{L}\p{N}-]+\.)+\p{L}{2,}(?::\d{1,5})?(?:\/\S*)?$/u;
  var PATH_RE = /^(?:~?\/|\.{1,2}\/|[A-Za-z]:\\|\\\\)/;
  var FILE_RE = /\.(?:pdf|docx?|xlsx?|pptx?|od[tsp]|csv|txt|md|rtf|png|jpe?g|gif|webp|svg|heic|mp[34]|mov|zip|rar|7z|gz|tgz|tar|log|json|ya?ml|xml|html?|[cm]?js|tsx?|py|go|rs|java|kt|rb|php|sql|sh|ps1|exe|msi|dmg|apk|iso)$/i;
  var VERSION_RE = /^v?\d+(?:\.\d+){1,3}(?:[-+][\p{L}\p{N}.]+)?$/iu;
  var DATE_TIME_RE = /^(?:\d{1,4}[-./]\d{1,2}[-./]\d{1,4}(?:[T ]\d{1,2}:\d{2}(?::\d{2})?)?|\d{1,2}:\d{2}(?::\d{2})?)$/;
  // @mention / #channel whose name reads as words ("@ivan.petrov", "#release-2026"), not "@QD2aAXNgr".
  var HANDLE_RE = /^[@#](\p{L}[\p{L}\p{N}_.-]*)$/u;
  function isHandle(v) {
    const m = HANDLE_RE.exec(v);
    if (!m) return false;
    const name = m[1].replace(/\d+$/, "");
    return WORD_PART_RE.test(name) || isWordyIdentifier(name);
  }
  var CRYPTO_ADDRESS_RE = /^(?:0x[a-fA-F0-9]{40}|(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62})$/;
  // Subresource-integrity / package hashes: "sha512-…".
  var DIGEST_RE = /^(?:sha(?:1|224|256|384|512)|md5)-[A-Za-z0-9+/]+=*$/i;
  function isLinkOrAddress(v) {
    return EMAIL_RE.test(v) || URLISH_RE.test(v);
  }
  function isOrdinaryShape(v) {
    return isLinkOrAddress(v) || HOSTNAME_RE.test(v) || PATH_RE.test(v) || FILE_RE.test(v) || VERSION_RE.test(v) || DATE_TIME_RE.test(v) || isHandle(v) || CRYPTO_ADDRESS_RE.test(v) || DIGEST_RE.test(v);
  }
  // Words joined by separators (branch names, slugs, file stems, host parts, COVID-19): every part
  // is a word, an abbreviation or a number. Typed secrets mix case and digits inside a part.
  var WORD_PART_RE = /^(?:\p{Ll}{2,}|\p{Lu}\p{Ll}+|\p{Lu}?\p{Ll}{2,}\d{1,4}|\p{Lu}{2,6}|\p{Lu}?\d+|\p{Lu}\d{1,2}|\p{Ll}\d{1,3}|\p{Ll}+(?:\p{Lu}\p{Ll}+)+|(?:\p{Lu}\p{Ll}+){2,})$/u;
  function isWordyIdentifier(v) {
    const parts = v.split(/[-_./:\\]+/).filter(Boolean);
    return parts.length >= 2 && parts.every((p) => WORD_PART_RE.test(p));
  }
  // Sentence punctuation after a value ("…is Hunter2-Corp.", "(password: X)") is not part of the
  // secret. Between two quotes everything is, and nothing after the second one.
  var CLOSING_BRACKET = { ")": "(", "]": "[", "}": "{" };
  function trimValueEnd(text, start, value) {
    let v = value;
    const counts = {};
    const count = (ch) => counts[ch] ??= v.split(ch).length - 1;
    const quote = /(?:-u|--user)[ \t]+(["'`])[^\s:"'`]{0,80}:$|(["'`])$/.exec(text.slice(Math.max(0, start - 100), start))?.slice(1).find(Boolean);
    if (quote) {
      const close = (v + (text[start + v.length] ?? "")).replace(/\\./g, "..").indexOf(quote, 1);
      if (close > 0) return v.slice(0, close);
    }
    for (; ; ) {
      if (v.length > 4 && /[.,;:]$/.test(v)) {
        v = v.slice(0, -1);
        continue;
      }
      const last = v.slice(-1);
      const open = CLOSING_BRACKET[last];
      if (open && count(open) < count(last)) {
        counts[last]--;
        v = v.slice(0, -1);
        continue;
      }
      return v;
    }
  }
  function hasInnerSpace(value) {
    return /\S\s+\S/.test(value);
  }
  // Letters only. A string of ten letters cannot reach 3.5 bits (log2(10) = 3.32), so a shorter one is
  // held to 85% of its maximum if it has capitals inside, more than a name such as TypeScript has.
  function looksRandomWord(value) {
    const ent = shannonEntropy(value);
    return ent >= 3.5 || /\p{Ll}\p{Lu}.*\p{Ll}\p{Lu}/u.test(value) && ent >= 0.85 * Math.log2(value.length);
  }
  // The word "password" in the languages people chat in. Words written with spaces stand alone;
  // CJK ones are written next to other characters.
  var PASSWORD_WORD = "(?:(?<![\\p{L}\\p{N}])(?:password|passwd|passcode|passphrase|pwd|парол(?:ь|я|ю|ем|и|ей)|heslo|hesla|hasło|haslo|passwort|kennwort|contraseña|contrasena|senha|clave|wachtwoord|lösenord|losenord|passord|adgangskode|salasana|jelszó|jelszo|şifre|sifre|parolă|lozinka|лозинка|гасло|κωδικός|סיסמ[הא]|mot de passe|mật khẩu|kata sandi|รหัสผ่าน)(?![\\p{L}\\p{N}])|密码|密碼|口令|パスワード|暗証番号|비밀번호|كلمة (?:المرور|السر)|पासवर्ड)";
  var RULES = [
    // ── Private keys (highest priority, beat everything) ──────────────────────
    {
      id: "private_key",
      type: "Private Key (PEM)",
      severity: "critical",
      priority: 100,
      regex: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)/g,
      valueGroup: 1,
      baseConfidence: 0.99,
      reason: "PEM private key block detected"
    },
    // ── Google service account (two-signal) ───────────────────────────────────
    {
      id: "gcp_service_account",
      type: "GCP Service Account Key",
      severity: "critical",
      priority: 95,
      regex: /"type"\s*:\s*"service_account"[\s\S]{0,500}?"private_key"\s*:\s*"([^"]{20,8192})/g,
      valueGroup: 1,
      baseConfidence: 0.97,
      reason: "Private key of a Google service account JSON"
    },
    // ── TOTP / HOTP authenticator setup URI (otpauth://) ─────────────────────
    {
      id: "totp_uri",
      type: "TOTP / 2FA Setup URI",
      severity: "critical",
      priority: 92,
      regex: /(otpauth:\/\/[th]otp\/[^\s"'`#]{0,200}\?[^\s"'`#]{0,500})/gi,
      valueGroup: 1,
      baseConfidence: 0.99,
      reason: "TOTP/HOTP authenticator setup URI containing shared secret",
      validator(value) {
        return /\bsecret=([A-Z2-7]{16,64})/i.test(value);
      }
    },
    // ── Azure connection string ────────────────────────────────────────────────
    {
      id: "azure_conn_string",
      type: "Azure Connection String",
      severity: "critical",
      priority: 90,
      regex: /(DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{44,};[^\s"'`]{0,200})/gi,
      valueGroup: 1,
      baseConfidence: 0.97,
      reason: "Azure storage connection string detected"
    },
    // ── Azure SAS token ───────────────────────────────────────────────────────
    {
      id: "azure_sas",
      type: "Azure SAS Token",
      severity: "high",
      priority: 89,
      regex: /(sv=\d{4}-\d{2}-\d{2}(?:&[^&\s"'`]{1,200}){1,20})/gi,
      valueGroup: 1,
      baseConfidence: 0.88,
      reason: "Azure Shared Access Signature token (sv= version + sig= signature)",
      validator(value) {
        return /&sig=[A-Za-z0-9+/%]{20,}/.test(value);
      }
    },
    // ── Slack webhook ─────────────────────────────────────────────────────────
    {
      id: "slack_webhook",
      type: "Slack Webhook URL",
      severity: "high",
      priority: 88,
      regex: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,})/g,
      valueGroup: 1,
      baseConfidence: 0.98,
      reason: "Slack incoming webhook URL detected"
    },
    // ── AWS Access Key ID (permanent AKIA + temporary STS ASIA) ──────────────
    {
      id: "aws_key",
      type: "AWS Access Key ID",
      severity: "critical",
      priority: 88,
      regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
      valueGroup: 1,
      baseConfidence: 0.99,
      reason: "AWS Access Key ID (AKIA=permanent IAM, ASIA=temporary STS)"
    },
    // ── JWT ───────────────────────────────────────────────────────────────────
    {
      id: "jwt",
      type: "JWT Token",
      severity: "high",
      priority: 85,
      regex: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})(?![\w-])/g,
      valueGroup: 1,
      baseConfidence: 0.75,
      reason: "JWT (three-part base64url with eyJ headers)",
      validator(value) {
        try {
          const header = value.split(".")[0];
          if (!header) return false;
          const pad = header.length % 4 === 0 ? "" : "=".repeat(4 - header.length % 4);
          const decoded = atob((header + pad).replace(/-/g, "+").replace(/_/g, "/"));
          JSON.parse(decoded);
          return true;
        } catch {
          return false;
        }
      }
    },
    // ── OpenAI API key ────────────────────────────────────────────────────────
    {
      id: "openai_key",
      type: "OpenAI API Key",
      severity: "critical",
      priority: 88,
      regex: /\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{48})(?![\w-])/g,
      valueGroup: 1,
      baseConfidence: 0.97,
      reason: "OpenAI API key (sk-proj-, sk-svcacct-, sk-admin- or legacy sk- prefix)"
    },
    // ── Anthropic API key ─────────────────────────────────────────────────────
    {
      id: "anthropic_key",
      type: "Anthropic API Key",
      severity: "critical",
      priority: 88,
      regex: /\b(sk-ant-[A-Za-z0-9_-]{20,})(?![\w-])/g,
      valueGroup: 1,
      baseConfidence: 0.98,
      reason: "Anthropic API key (sk-ant- prefix)"
    },
    // ── Google API key ────────────────────────────────────────────────────────
    {
      id: "google_api_key",
      type: "Google API Key",
      severity: "high",
      priority: 87,
      regex: /\b(AIza[0-9A-Za-z_-]{35})(?![\w-])/g,
      valueGroup: 1,
      baseConfidence: 0.95,
      reason: "Google API key (AIza prefix + 35 chars)"
    },
    // ── Stripe ────────────────────────────────────────────────────────────────
    {
      id: "stripe_key",
      type: "Stripe Secret Key",
      severity: "critical",
      priority: 88,
      regex: /\b(sk_live_[0-9a-zA-Z]{20,}|rk_live_[0-9a-zA-Z]{20,})\b/g,
      valueGroup: 1,
      baseConfidence: 0.98,
      reason: "Stripe live secret/restricted key"
    },
    {
      id: "stripe_webhook",
      type: "Stripe Webhook Secret",
      severity: "high",
      priority: 86,
      regex: /\b(whsec_[0-9a-zA-Z]{20,})\b/g,
      valueGroup: 1,
      baseConfidence: 0.97,
      reason: "Stripe webhook signing secret"
    },
    // ── GitLab PAT ────────────────────────────────────────────────────────────
    {
      id: "gitlab_token",
      type: "GitLab Personal Access Token",
      severity: "high",
      priority: 87,
      regex: /\b(glpat-[0-9A-Za-z_-]{20,})(?![\w-])/g,
      valueGroup: 1,
      baseConfidence: 0.98,
      reason: "GitLab PAT (glpat- prefix)"
    },
    // ── GitHub tokens ─────────────────────────────────────────────────────────
    {
      id: "github_token",
      type: "GitHub Token",
      severity: "critical",
      priority: 88,
      regex: /\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})\b/g,
      valueGroup: 1,
      baseConfidence: 0.99,
      reason: "GitHub token (ghp_/gho_/ghu_/ghs_/ghr_ or github_pat_ prefix)"
    },
    // ── npm token ─────────────────────────────────────────────────────────────
    {
      id: "npm_token",
      type: "npm Access Token",
      severity: "high",
      priority: 87,
      regex: /\b(npm_[A-Za-z0-9]{36})\b/g,
      valueGroup: 1,
      baseConfidence: 0.98,
      reason: "npm automation/publish token (npm_ prefix)"
    },
    // ── Docker Hub token ──────────────────────────────────────────────────────
    {
      id: "docker_token",
      type: "Docker Hub Token",
      severity: "high",
      priority: 87,
      regex: /\b(dckr_pat_[A-Za-z0-9_-]{20,})(?![\w-])/g,
      valueGroup: 1,
      baseConfidence: 0.98,
      reason: "Docker Hub personal access token (dckr_pat_ prefix)"
    },
    // ── Mailchimp API key ─────────────────────────────────────────────────────
    {
      id: "mailchimp_key",
      type: "Mailchimp API Key",
      severity: "high",
      priority: 87,
      regex: /\b([0-9a-f]{32}-us\d{1,2})\b/g,
      valueGroup: 1,
      baseConfidence: 0.95,
      reason: "Mailchimp API key (32 hex chars + -us<datacenter> suffix)"
    },
    // ── TOTP / 2FA secret key in setup context ───────────────────────────────
    // Handles both compact (JBSWY3DPEHPK3PXP) and space-separated display form
    // (JBSW Y3DP EHPK 3PXP) that authenticator apps show for manual entry.
    {
      id: "totp_secret",
      type: "TOTP / 2FA Secret Key",
      severity: "critical",
      priority: 89,
      regex: /(?:^|[\s,;({])(?:(?:2fa|totp|mfa|otp)[_\-\s]?(?:key|secret|seed|code)?|authenticator[_\-\s]?(?:key|secret|seed)?)[ \t]*[:=][ \t]*((?:[A-Z2-7]{4,8}(?:[ ][A-Z2-7]{4,8})+)|[A-Z2-7]{16,64})/gim,
      valueGroup: 1,
      baseConfidence: 0.88,
      reason: "2FA/TOTP authenticator secret key (Base32) \u2014 compact or space-separated form",
      validator(value) {
        const stripped = value.replace(/\s+/g, "");
        if (!/^[A-Z2-7]{16,}$/i.test(stripped)) return false;
        return /[2-7]/.test(stripped);
      }
    },
    // ── Telegram bot token ────────────────────────────────────────────────────
    {
      id: "telegram_token",
      type: "Telegram Bot Token",
      severity: "high",
      priority: 86,
      regex: /\b([0-9]{8,10}:[A-Za-z0-9_-]{34,46})(?![\w-])/g,
      valueGroup: 1,
      baseConfidence: 0.9,
      reason: "Telegram bot token (numeric ID:base64url format)"
    },
    // ── Discord bot token ─────────────────────────────────────────────────────
    {
      id: "discord_token",
      type: "Discord Bot Token",
      severity: "high",
      priority: 86,
      regex: /\b([MNO][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,})(?![\w-])/g,
      valueGroup: 1,
      baseConfidence: 0.9,
      reason: "Discord bot token (base64 bot id starting M/N/O, dot-separated structure)"
    },
    // ── Bearer token ─────────────────────────────────────────────────────────
    {
      id: "bearer",
      type: "Bearer Token",
      severity: "high",
      priority: 80,
      regex: /\bBearer\s+([A-Za-z0-9\-._~+/]{16,}=*)/g,
      valueGroup: 1,
      minEntropy: 3,
      baseConfidence: 0.8,
      reason: "Bearer token in Authorization header style"
    },
    // ── Magic link / one-time login URL ──────────────────────────────────────
    // Only matches param names specific to magic-link auth to minimise FP on
    // generic `?token=` tracking pixels, redirect tokens, etc.
    {
      id: "magic_link",
      type: "Magic Link / Auth Token URL",
      severity: "high",
      priority: 79,
      regex: /\b(https?:\/\/[^\s"'`#?]{4,200}[?&](?:magic_?token|magic_?link|login_?token|verify_?token|confirm_?token|otp_?token|auth_?code)=([A-Za-z0-9_\-.~+/=]{16,512})(?:[^\s"'`#]*)?)/gi,
      valueGroup: 2,
      minEntropy: 3,
      baseConfidence: 0.82,
      reason: "Magic link URL with embedded one-time authentication token"
    },
    // ── AWS Secret Access Key ─────────────────────────────────────────────────
    {
      id: "aws_secret",
      type: "AWS Secret Access Key",
      severity: "critical",
      priority: 85,
      regex: /(?:aws[_-]?secret(?:[_-]?access)?[_-]?key|secret[_-]?access[_-]?key)\s*[:=]\s*["'`]?([A-Za-z0-9/+]{40})["'`]?/gi,
      valueGroup: 1,
      baseConfidence: 0.95,
      reason: "AWS Secret Access Key (40-char base64 value)"
    },
    // ── AWS session token ─────────────────────────────────────────────────────
    {
      id: "aws_session_token",
      type: "AWS Session Token",
      severity: "critical",
      priority: 85,
      regex: /(?:aws[_-]?session[_-]?token|session[_-]?token)\s*[:=]\s*["'`]?([A-Za-z0-9/+=]{80,})["'`]?/gi,
      valueGroup: 1,
      minEntropy: 3.5,
      baseConfidence: 0.9,
      reason: "AWS temporary session token (>= 80 char base64)"
    },
    // ── Database / service connection strings ─────────────────────────────────
    {
      id: "connection_string",
      type: "Database Connection String",
      severity: "critical",
      priority: 84,
      // {0,64} allows empty username e.g. redis://:password@host
      regex: /((?:https?|postgres(?:ql)?|mysql|mariadb|mssql|sqlserver|oracle|mongodb(?:\+srv)?|redis(?:s)?|amqps?):\/\/[^\s:/"'`]{0,64}:[^\s"'`]{3,256}@[^\s"'`@]{4,512})/gi,
      valueGroup: 1,
      baseConfidence: 0.92,
      reason: "Service connection string with embedded credentials",
      validator(value) {
        const m = /^[^:]+:\/\/[^:@]*:([^@]+)@/.exec(value);
        if (m) {
          let pass = m[1] ?? "";
          try { pass = decodeURIComponent(pass); } catch {} // a stray "%" in a password typed unescaped
          if (isPlaceholder(pass)) return false;
        }
        return true;
      }
    },
    // ── Git clone / CI URL with bare token credential (https://TOKEN@host) ──────
    // user:pass form is already caught by connection_string; this handles the no-colon case.
    {
      id: "git_clone_cred",
      type: "Git Clone URL with Embedded Credential",
      severity: "critical",
      priority: 86,
      regex: /(https?:\/\/([A-Za-z0-9_\-.]{8,256})@(?:[A-Za-z0-9_-]+\.)+[A-Za-z]{2,}(?:\/[^\s"'`]*)?)/gi,
      valueGroup: 1,
      baseConfidence: 0.85,
      reason: "HTTPS URL with bare token before @ (git clone / CI token form)",
      validator(value) {
        const m = /^https?:\/\/([A-Za-z0-9_\-.]+)@/.exec(value);
        if (!m?.[1]) return false;
        const cred = m[1];
        if (isPlaceholder(cred)) return false;
        return shannonEntropy(cred) >= 3.5 || cred.length >= 24;
      }
    },
    // ── SSH inline credential (user@ip[:port]:pass) ───────────────────────────
    {
      id: "ssh_inline_cred",
      type: "SSH Inline Credential",
      severity: "high",
      priority: 83,
      // IP-only (not hostnames) to reduce FP; password chars exclude / so SCP paths won't match
      regex: /\b([A-Za-z][A-Za-z0-9._-]{0,31})@((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?:([A-Za-z0-9!@#$%^&*_+\-.]{4,128})/g,
      valueGroup: 4,
      minEntropy: 2.5,
      baseConfidence: 0.75,
      reason: "SSH credential with inline password (user@ip[:port]:password)",
      validator(value) {
        if (/^\d+$/.test(value)) return false;
        return /[A-Za-z]/.test(value);
      }
    },
    // ── Slack token ───────────────────────────────────────────────────────────
    {
      id: "slack_token",
      type: "Slack API Token",
      severity: "high",
      priority: 87,
      regex: /\b(xox[bpars]-[0-9A-Za-z-]{10,})(?![\w-])/g,
      valueGroup: 1,
      baseConfidence: 0.97,
      reason: "Slack API token (xoxb/xoxp/xoxa/xoxr/xoxs prefix)"
    },
    // ── Passwords on command lines ────────────────────────────────────────────
    // "-p VALUE" with a space is a port (ssh, docker), a path (mkdir -p) or a prompt (mysql -p db),
    // and -P is a port: only the forms below carry a password.
    {
      id: "cli_password_flag",
      type: "CLI Password Flag",
      severity: "high",
      priority: 75,
      keyword: true,
      // --password=val / --password val (any tool); mysql-style -pVAL glued to the flag
      regex: /(?:--(?:password|passwd|pass)(?:=|[ \t]+)|(?:^|[\s;|&`(])-p(?=[^\s\-/.~"'`]))["'`]?([^\s"'`]{4,256})/gm,
      valueGroup: 1,
      minEntropy: 2.5,
      baseConfidence: 0.75,
      reason: "Password passed on a command line (--password, mysql -pVALUE)",
      validator(value) {
        return !/^\d+$/.test(value);
      }
    },
    {
      id: "cli_password_flag",
      type: "CLI Password Flag",
      severity: "high",
      priority: 75,
      keyword: true,
      // sshpass -p VAL, redis-cli … -a VAL, curl … -u user:VAL
      regex: /(?:\bsshpass[ \t]+-p[ \t]*|\bredis-cli\b[^\r\n]{0,200}?[ \t]-a[ \t]+|\bcurl\b[^\r\n]{0,400}?[ \t](?:-u|--user)[ \t]+["'`]?[^\s:"'`]+:)["'`]?([^\s"'`]{4,256})/gm,
      valueGroup: 1,
      minEntropy: 2.5,
      baseConfidence: 0.8,
      reason: "Password passed on a command line (sshpass -p, redis-cli -a, curl -u user:password)",
      validator(value) {
        return !/^\d+$/.test(value);
      }
    },
    {
      id: "cli_password_flag",
      type: "CLI Password Flag",
      severity: "high",
      priority: 75,
      // --password="two words", -p'two words', sshpass -p 'two words', redis-cli -a 'two words', curl -u "user:two words"
      regex: /(?:--(?:password|passwd|pass)(?:=|[ \t]+)|(?:^|[\s;|&`(])-p|\bsshpass[ \t]+-p[ \t]*|\bredis-cli\b[^\r\n]{0,200}?[ \t]-a[ \t]+|\bcurl\b[^\r\n]{0,400}?[ \t](?:-u|--user)[ \t]+(?=["'][^\s:"']+:))(["'])(?:(?<=[ \t](?:-u|--user)[ \t]+["'])[^\s:"']+:)?((?:\\.|(?!\1)[^\\\r\n]){4,256})\1/gm,
      valueGroup: 2,
      baseConfidence: 0.8,
      reason: "Quoted password with spaces on a command line",
      validator: hasInnerSpace
    },
    // ── Software license / product key in key=value context ─────────────────
    {
      id: "license_key",
      type: "Software License / Product Key",
      severity: "high",
      priority: 76,
      regex: /(?:^|[\s,;({])(?:license[_\-\s]?(?:key|code|number)?|product[_\-\s]?key|serial[_\-\s]?(?:number|key|code)?|activation[_\-\s]?(?:key|code)|reg(?:istration)?[_\-\s]?(?:key|code))[ \t]*[:=][ \t]*["'`]?([A-Z0-9]{4,8}(?:-[A-Z0-9]{4,8}){3,7})["'`]?/gim,
      valueGroup: 1,
      baseConfidence: 0.82,
      reason: "Software license or product key in key=value context",
      validator(value) {
        const stripped = value.replace(/-/g, "");
        if (/^(.)\1+$/.test(stripped)) return false;
        return /[A-Z]/.test(value) && /[0-9]/.test(value);
      }
    },
    // ── Standalone 5×5 product key (Windows / Office / most retail software) ─
    {
      id: "license_key_pattern",
      type: "Software License / Product Key",
      severity: "high",
      priority: 74,
      regex: /\b([A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5})\b/g,
      valueGroup: 1,
      minEntropy: 3.5,
      baseConfidence: 0.78,
      reason: "Software product key in 5\xD75 dash-separated format (Windows/Office style)",
      validator(value) {
        const stripped = value.replace(/-/g, "");
        if (/^(.)\1+$/.test(stripped)) return false;
        return /[A-Z]/.test(value) && /[0-9]/.test(value);
      }
    },
    // ── Generic key=value patterns (lower priority, entropy-gated) ───────────
    {
      id: "password",
      type: "Password",
      severity: "high",
      // Priority 55 (above the generic ≤50 threshold in adjustConfidence) so the
      // keyword "password" alone carries enough signal — no entropy/length penalties.
      priority: 55,
      keyword: true,
      // "password: X", "my password is X", "temp password for our login panel: X",
      // "пароль от почты: X", "Kennwort lautet X", "密码：X", "pass: X" (not "pass this on: …").
      regex: new RegExp(String.raw`(?:${PASSWORD_WORD}[^=:：\r\n]{0,80}?|(?<![\p{L}\p{N}])pass(?=[ \t]*[:=：]))(?:[ \t]*[:=：][ \t]*|[ \t]+(?:is|was|lautet|ist|est|es|é|это)[ \t]+|[ \t]*[—–][ \t]*|[ \t]+-[ \t]+)["'\x60]?(\S{4,256})`, "giu"),
      valueGroup: 1,
      minEntropy: 2,
      baseConfidence: 0.7,
      reason: "Password key/value assignment",
      validator(value) {
        return !/^\p{L}+$/u.test(value) || looksRandomWord(value);
      }
    },
    {
      id: "password",
      type: "Password",
      severity: "high",
      priority: 55,
      // password: "two words", "the password is 'two words'": the unquoted rule stops at the space.
      regex: new RegExp(String.raw`${PASSWORD_WORD}[^=:：\r\n]{0,80}?(?:[ \t]*[:=：][ \t]*|[ \t]+(?:is|was|lautet|ist|est|es|é|это)[ \t]+)(["'\x60])((?:\\.|(?!\1)[^\\\r\n]){4,256})\1`, "giu"),
      valueGroup: 2,
      baseConfidence: 0.7,
      reason: "Quoted password with spaces",
      validator(value) {
        return hasInnerSpace(value) && !new RegExp(PASSWORD_WORD, "iu").test(value); // "Enter your password"
      }
    },
    {
      id: "password",
      type: "Password",
      severity: "high",
      priority: 55,
      keyword: true,
      // "Password Hunter2!", "логин admin, пароль Hunter2!": the keyword right before the value.
      regex: new RegExp(String.raw`${PASSWORD_WORD}[ \t]+["'\x60]?(\S{4,256})`, "giu"),
      valueGroup: 1,
      minEntropy: 2,
      baseConfidence: 0.7,
      reason: "Password right after the word password",
      validator(value) {
        return /[\p{N}\p{P}\p{S}]/u.test(value) && /\p{L}/u.test(value);
      }
    },
    {
      id: "password",
      type: "PIN Code",
      severity: "high",
      priority: 55,
      keyword: true,
      // "PIN: 4821", "Пин от карты 4815", "pin code 7730": the word PIN, then 4-8 digits.
      regex: /(?<![\p{L}\p{N}])(?:pin|pincode|pin-code|пин|пинкод|пин-код)(?![\p{L}\p{N}])[^\d\r\n]{0,30}?(?<![\p{N}])(\d{4,8})(?![\p{N}])/giu,
      valueGroup: 1,
      baseConfidence: 0.7,
      reason: "PIN code next to the word PIN",
      validator(value) {
        return !/^(\d)\1+$/.test(value);
      }
    },
    {
      id: "api_key",
      keyword: true,
      type: "API Key / Secret",
      severity: "high",
      priority: 50,
      regex: /(?:^|[\s,;({])(?:api[_-]?(?:key|secret|token)|apikey)[ \t]*(?:=|:=?|:)[ \t]*["'`]?(\S{8,256})["'`]?/gim,
      valueGroup: 1,
      minEntropy: 3,
      baseConfidence: 0.7,
      reason: "API key/secret key/value assignment"
    },
    {
      id: "token",
      keyword: true,
      type: "Auth Token",
      severity: "high",
      priority: 50,
      regex: /(?:^|[\s,;({])(?:(?:access|auth|refresh|id|session|user)[_-]?token|token)[ \t]*(?:=|:=?|:)[ \t]*["'`]?(\S{8,512})["'`]?/gim,
      valueGroup: 1,
      minEntropy: 3,
      baseConfidence: 0.65,
      reason: "Auth token key/value assignment"
    },
    {
      id: "secret_generic",
      keyword: true,
      type: "Secret / Credential",
      severity: "medium",
      priority: 40,
      regex: /(?:^|[\s,;({])(?:secret|client[_-]?secret|private[_-]?key|credentials?)[ \t]*(?:=|:=?|:)[ \t]*["'`]?(\S{8,256})["'`]?/gim,
      valueGroup: 1,
      minEntropy: 3.5,
      baseConfidence: 0.6,
      reason: "Generic secret key/value assignment"
    },
    // ── Credential pair: "label : HighEntropyPassword123" at line start ────────
    // Catches formats like "admin : SuperPassword123" that lack a known key name.
    // Requires digit + upper + lower (password complexity) to minimize FP.
    {
      id: "credential_pair",
      type: "Credential Pair",
      severity: "high",
      priority: 30,
      regex: /(?:^|[\r\n])(?!(?:subject|from|to|cc|bcc|reply-to|sender|date|re|fwd?|author|by|version|release|branch|commit|tag|build|model|file|path|url|link|host|server|site|website|e-?mail|mail|phone|tel|name|title|id|ref|order|invoice|ticket)[ \t]*:)([A-Za-z][A-Za-z0-9_-]{0,30})[ \t]*:[ \t]*([A-Za-z0-9!@#$%^&*_+\-=.]{8,127})/gim,
      valueGroup: 2,
      minEntropy: 3.2,
      baseConfidence: 0.62,
      reason: "Credential pair: identifier followed by complex password-like value",
      validator(value) {
        if (isOrdinaryShape(value) || isWordyIdentifier(value)) return false;
        return /[A-Z]/.test(value) && /[a-z]/.test(value) && /[0-9]/.test(value);
      }
    }
  ];
  function adjustConfidence(rule, value, fullMatch) {
    let conf = rule.baseConfidence;
    if (rule.id === "jwt") {
      try {
        const h = value.split(".")[0];
        if (!h) throw new Error("missing JWT header");
        const pad = h.length % 4 === 0 ? "" : "=".repeat(4 - h.length % 4);
        JSON.parse(atob((h + pad).replace(/-/g, "+").replace(/_/g, "/")));
        conf = 0.9;
      } catch {
        conf = 0.75;
      }
    }
    if (rule.priority <= 50) {
      const ent = shannonEntropy(value);
      if (ent >= 4) conf = Math.min(conf + 0.15, 0.92);
      else if (ent >= 3.5) conf = Math.min(conf + 0.08, 0.85);
      else if (ent < 3) conf = Math.max(conf - 0.2, 0.3);
      if (hasMixedClasses(value)) conf = Math.min(conf + 0.05, 0.92);
      if (value.length < 12) conf -= 0.1;
      if (value.length >= 32) conf += 0.05;
      conf = Math.max(0, Math.min(1, conf));
    }
    return conf;
  }
  var GENERIC_KV_RE = /(?:^|[\s,;({])([A-Za-z][A-Za-z0-9_-]{1,40})[ \t]*(?:=(?!=)|:=?|:(?!\/\/))[ \t]*["'`]?([^\s"'`\r\n]{8,4096})["'`]?/gm;
  var GENERIC_KEY_WORDS = /* @__PURE__ */ new Set([
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "api_secret",
    "token",
    "access_token",
    "auth_token",
    "refresh_token",
    "session_token",
    "id_token",
    "private_key",
    "signing_key",
    "encryption_key",
    "authorization",
    "credentials",
    "private",
    "credential"
  ]);
  var NON_SECRET_LABELS = /* @__PURE__ */ new Set([
    "id",
    "uid",
    "uuid",
    "guid",
    "ticket",
    "issue",
    "bug",
    "case",
    "pr",
    "order",
    "invoice",
    "receipt",
    "tracking",
    "phone",
    "tel",
    "mobile",
    "fax",
    "zip",
    "postal",
    "postcode",
    "port",
    "version",
    "build",
    "room",
    "date",
    "time",
    "year",
    "amount",
    "price",
    "total",
    "sum",
    "email",
    "mail",
    "from",
    "to",
    "cc",
    "bcc",
    "subject",
    "re",
    "fwd",
    "author",
    "version",
    "release",
    "branch",
    "commit",
    "tag",
    "model",
    "file",
    "path",
    "url",
    "link",
    "host",
    "server",
    "site",
    "website",
    "name",
    "iban",
    "swift",
    "bic",
    "\u0438\u0442\u043E\u0433\u043E",
    "\u0441\u0443\u043C\u043C\u0430",
    "\u0442\u0435\u043B\u0435\u0444\u043E\u043D",
    "\u0442\u0435\u043B",
    "\u0438\u043D\u043D",
    "\u043A\u043F\u043F",
    "\u043E\u0433\u0440\u043D",
    "\u0431\u0438\u043A",
    "\u0441\u0447\u0435\u0442",
    "\u0441\u0447\u0451\u0442",
    "\u043D\u043E\u043C\u0435\u0440",
    "\u0437\u0430\u043A\u0430\u0437",
    "\u0434\u0430\u0442\u0430",
    "\u0430\u0434\u0440\u0435\u0441",
    "\u043F\u043E\u0447\u0442\u0430",
    "\u0442\u0435\u043C\u0430",
    "\u0430\u0432\u0442\u043E\u0440",
    "\u0432\u0435\u0440\u0441\u0438\u044F",
    "\u0444\u0430\u0439\u043B",
    "\u0441\u0441\u044B\u043B\u043A\u0430",
    "\u0441\u0430\u0439\u0442",
    "\u0441\u0435\u0440\u0432\u0435\u0440"
  ]);
  // "<label> <value>" or "<label>: <value>" alone on a line, the label in any language. A value
  // shaped like a typed password (letters and digits, three character classes, not words joined
  // by separators) counts under any label; a PIN, a code or a weaker value only under a label that
  // names a credential.
  var LANGUAGE_AGNOSTIC_CREDENTIAL_RE = /(?:^|(?<=[\r\n]))[ \t]*([\p{L}\p{N}][\p{L}\p{M}\p{N}_-]{1,40}(?:[ \t]+[\p{L}\p{M}\p{N}_-]{1,40}){0,3})([ \t]*[:=：][ \t]*|[ \t]+)(["'`]?)([^\s"'`\r\n]{4,256})\3[ \t]*(?=$|[\r\n])/gmu;
  // Labels that name a credential (normalized: lower case, no spaces, dots, dashes or
  // underscores); an inflected form may add up to two letters (пароля, pins, кода).
  var CREDENTIAL_LABEL_ROOTS = [
    "password", "passwd", "passcode", "passphrase", "pass", "pwd", "pin", "pincode", "code", "otp", "key", "secret", "token", "wifi", "wlan", "2fa", "mfa", "cvv", "cvc",
    "парол", "ключ", "код", "пин", "пинкод", "секрет", "токен", "вайфай", "гасло", "лозинк",
    "passwort", "kennwort", "schlüssel", "schluessel", "geheimnis", "zugangscode", "motdepasse", "mdp", "clé", "cle",
    "contraseña", "contrasena", "clave", "senha", "chave", "código", "codigo", "chiave", "codice", "parola", "wachtwoord", "sleutel",
    "hasło", "haslo", "klucz", "kod", "heslo", "klíč", "klic", "kód", "lösenord", "losenord", "passord", "adgangskode", "kode",
    "nøgle", "nyckel", "salasana", "avain", "koodi", "jelszó", "jelszo", "kulcs", "şifre", "sifre", "anahtar", "parolă", "cheie", "cod",
    "κωδικός", "κωδικος", "סיסמה", "סיסמא", "קוד", "رمز", "مفتاح", "पासवर्ड",
    "密码", "密碼", "口令", "密钥", "验证码", "パスワード", "暗証番号", "비밀번호", "암호",
    "mậtkhẩu", "รหัสผ่าน", "รหัส", "katasandi", "sandi", "kunci"
  ];
  function normalizeLabel(label) {
    return label.toLowerCase().replace(/[\s._-]+/g, "");
  }
  function isCredentialLabel(label) {
    const l = normalizeLabel(label);
    return CREDENTIAL_LABEL_ROOTS.some((r) => l === r || r.length >= 3 && l.startsWith(r) && l.length - r.length <= 2 && /^\p{L}+$/u.test(l.slice(r.length)));
  }
  function isNonSecretLabel(label) {
    return NON_SECRET_LABELS.has(normalizeLabel(label));
  }
  // Under a credential label: a PIN or code of 4-12 digits, or any value with a digit or a symbol;
  // a plain word only if it looks random (a word after "Код:" is usually a status, not a code).
  function isCredentialValueForLabel(value) {
    if (/^\d+$/.test(value)) return value.length <= 12 && !/^(\d)\1+$/.test(value);
    return !/^\p{L}+$/u.test(value) || looksRandomWord(value);
  }
  // Under any label: shaped like a typed password.
  function isStrongCredentialValue(value) {
    if (value.length < 8 || value.length > 128) return false;
    if (!hasLetterAndDigit(value) || characterClassCount(value) < 3) return false;
    // Serials, MAC addresses and order codes are upper case and digits; typed passwords have a
    // lower-case letter (scripts without case aside).
    if (/\p{Lu}/u.test(value) && !/\p{Ll}/u.test(value)) return false;
    if (isWordyIdentifier(value) || isUuidOrHash(value, "")) return false;
    return shannonEntropy(value) >= 2.8;
  }
  function languageAgnosticCredentialConfidence(value) {
    if (/^\d+$/.test(value)) {
      return value.length >= 8 ? 0.66 : 0.62;
    }
    let confidence = 0.62;
    const ent = shannonEntropy(value);
    const classes = characterClassCount(value);
    confidence += Math.min(Math.max(ent - 3, 0) * 0.08, 0.18);
    if (hasLetterAndDigit(value)) confidence += 0.05;
    if (classes >= 3) confidence += 0.05;
    if (value.length >= 16) confidence += 0.04;
    return Math.max(0.6, Math.min(0.85, confidence));
  }
  function runGenericKV(text) {
    const hits = [];
    GENERIC_KV_RE.lastIndex = 0;
    let m;
    while ((m = GENERIC_KV_RE.exec(text)) !== null) {
      const key = m[1];
      const value = m[2];
      if (!key || !value) continue;
      const keyLower = key.toLowerCase().replace(/-/g, "_");
      if (!GENERIC_KEY_WORDS.has(keyLower)) continue;
      // start/end cover the value only, as in the RULES loop: replacing it keeps "key=".
      const start = m.index + m[0].lastIndexOf(value);
      const trimmed = trimValueEnd(text, start, value);
      hits.push({ fullMatch: m[0].trimStart(), key, value: trimmed, start, end: start + trimmed.length });
    }
    return hits;
  }
  function runLanguageAgnosticCredentials(text) {
    const hits = [];
    LANGUAGE_AGNOSTIC_CREDENTIAL_RE.lastIndex = 0;
    let m;
    while ((m = LANGUAGE_AGNOSTIC_CREDENTIAL_RE.exec(text)) !== null) {
      const label = m[1];
      const start = m.index + m[0].lastIndexOf(m[4]);
      const value = m[4] && trimValueEnd(text, start, m[4]);
      if (!label || !value || !/\p{L}/u.test(label)) continue;
      if (isPlaceholder(value) || isOrdinaryShape(value)) continue;
      const words = label.split(/[ \t]+/);
      if (words.length > 1) {
        // Several words before the value: only with ":" or "=" and a word that names a credential.
        if (!/[:=\uFF1A]/.test(m[2]) || !words.some(isCredentialLabel) || !isCredentialValueForLabel(value)) continue;
      } else if (isCredentialLabel(label) ? !isCredentialValueForLabel(value) : isNonSecretLabel(label) || !isStrongCredentialValue(value)) continue;
      hits.push({
        fullMatch: m[0].trim(),
        label,
        value,
        start,
        end: start + value.length,
        confidence: languageAgnosticCredentialConfidence(value)
      });
    }
    return hits;
  }
  var STAT_PRIORITY = {
    inline_credential: 16,
    high_entropy_token: 15
  };
  function getOverlapPriority(id) {
    const rule = RULES.find((r) => r.id === id);
    return rule?.priority ?? (STAT_PRIORITY[id] ?? 0);
  }
  function resolveOverlaps(findings) {
    const sorted = [...findings].sort((a, b) => {
      const pA = getOverlapPriority(a.id);
      const pB = getOverlapPriority(b.id);
      if (pA !== pB) return pB - pA;
      const lenA = a.end - a.start;
      const lenB = b.end - b.start;
      if (lenA !== lenB) return lenB - lenA;
      return b.confidence - a.confidence;
    });
    const kept = [];
    const taken = new Uint8Array(findings.reduce((max, f) => Math.max(max, f.end), 0));
    for (const f of sorted) {
      if (taken.subarray(f.start, f.end).includes(1)) continue;
      taken.fill(1, f.start, f.end);
      kept.push(f);
    }
    return kept.sort((a, b) => a.start - b.start);
  }
  function countAsciiCharClasses(s) {
    let upper = false, lower = false, digit = false, symbol = false;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c >= 65 && c <= 90) upper = true;
      else if (c >= 97 && c <= 122) lower = true;
      else if (c >= 48 && c <= 57) digit = true;
      else symbol = true;
      if (upper && lower && digit && symbol) return 4;
    }
    return (upper ? 1 : 0) + (lower ? 1 : 0) + (digit ? 1 : 0) + (symbol ? 1 : 0);
  }
  var STAT_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  var STAT_HEX_LOWER_RE = /^[0-9a-f]{32,64}$/;
  var STAT_ETH_RE = /^0x[a-fA-F0-9]{40}$/;
  var STAT_BTC_RE = /^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$/;
  var STAT_UPS_RE = /^1Z[0-9A-Z]{16}$/;
  var STAT_NUMERIC_RE = /^\d{10,}$/;
  var STAT_SKU_RE = /^[A-Z0-9]{1,4}(-[A-Z0-9]{1,8}){1,5}$/;
  var STAT_SC_RE = /^\{SC:\d{4}\}$/;
  function isStatExcluded(token) {
    if (STAT_SC_RE.test(token)) return true;
    if (STAT_UUID_RE.test(token)) return true;
    if (STAT_HEX_LOWER_RE.test(token)) return true;
    if (STAT_ETH_RE.test(token)) return true;
    if (STAT_BTC_RE.test(token)) return true;
    if (STAT_UPS_RE.test(token)) return true;
    if (STAT_NUMERIC_RE.test(token)) return true;
    if (STAT_SKU_RE.test(token)) return true;
    return false;
  }
  // Credential words near a token, as whole words ("key" but not "keyboard" or "monkey", "auth"
  // but not "author").
  var CONTEXT_KW_RE = new RegExp(String.raw`${PASSWORD_WORD}|(?<![\p{L}\p{N}])(?:pass|secret|secrets|token|tokens|key|keys|auth|credentials?|api[_-]?key|pin|wifi|wi-fi|\u043A\u043B\u044E\u0447\p{L}{0,2}|\u0442\u043E\u043A\u0435\u043D\p{L}{0,2}|\u0441\u0435\u043A\u0440\u0435\u0442\p{L}{0,2})(?![\p{L}\p{N}])`, "iu");
  function hasContextKeyword(text, tStart, tEnd) {
    const lo = Math.max(0, tStart - 50);
    const hi = Math.min(text.length, tEnd + 50);
    const ctx = text.slice(lo, tStart) + text.slice(tEnd, hi);
    return CONTEXT_KW_RE.test(ctx);
  }
  var TOK_DELIM_RE = /[\s,;`'"()\[\]{}<>]+/g;
  function tokenizeText(text) {
    const result = [];
    TOK_DELIM_RE.lastIndex = 0;
    let lastEnd = 0;
    let m;
    while ((m = TOK_DELIM_RE.exec(text)) !== null) {
      if (m.index > lastEnd) {
        result.push({ token: text.slice(lastEnd, m.index), start: lastEnd, isUrlValue: false });
      }
      lastEnd = m.index + m[0].length;
    }
    if (lastEnd < text.length) {
      result.push({ token: text.slice(lastEnd), start: lastEnd, isUrlValue: false });
    }
    return result;
  }
  var URL_QP_RE = /[?&](token|key|secret|password|auth|api_key|apikey|access_token|refresh_token|sig|signature|sessionid|jwt)=([^\s&"'`#,;)([\]{}<>]+)/gi;
  function extractUrlQueryCandidates(text) {
    const result = [];
    URL_QP_RE.lastIndex = 0;
    let m;
    while ((m = URL_QP_RE.exec(text)) !== null) {
      const value = m[2];
      if (!value) continue;
      const start = m.index + m[0].length - value.length;
      result.push({ token: value, start, isUrlValue: true });
    }
    return result;
  }
  var STAT_DEFAULTS = {
    enabled: true,
    minLength: 12,
    minEntropy: 3.5,
    minClasses: 3,
    minEntropyWithContext: 3,
    scanUrlQueryParams: true
  };
  // A label glued to a token ("DB_PASSWORD=…", "admin:…" of curl -u, "密码：…") is not part of the
  // secret. The label has to read as a word; otherwise ("j=GMf*zz…") the "=" belongs to the token.
  var GLUED_LABEL_RE = /^(\p{Ll}{3,40}|\p{Lu}[\p{Ll}]{2,39}|(?=[\p{Lu}\d_]{0,39}\p{Lu})[\p{Lu}\d_]{3,40}|[\p{Lo}]{1,20})[=:：](?!\/\/)(.+)$/u;
  function scoreStatToken(text, token, start, isUrlValue, o) {
    if (token.length < 8) return null;
    if (isPlaceholder(token) || isStatExcluded(token) || isOrdinaryShape(token) || isWordyIdentifier(token)) return null;
    const end = start + token.length;
    const ctxBoost = hasContextKeyword(text, start, end);
    // A credential word nearby lets a shorter token without symbols through, if it mixes letters
    // and digits; without one, a token needs all four classes.
    const minLength = isUrlValue || !ctxBoost ? o.minLength : 8;
    if (token.length < minLength) return null;
    const hasNonAscii = /[^\x00-\x7f]/.test(token);
    const classes = hasNonAscii ? characterClassCount(token) : countAsciiCharClasses(token);
    const effectiveMinClasses = isUrlValue || ctxBoost ? o.minClasses : Math.max(o.minClasses, 4);
    if (classes < effectiveMinClasses) return null;
    if (ctxBoost && !isUrlValue && !hasLetterAndDigit(token)) return null;
    // The entropy of a string over its own characters cannot exceed log2(length): 3.58 bits for
    // 12 characters. A fixed 3.5-bit bar rejected most random 12-character passwords, so short
    // tokens are held to 85% of their maximum instead (75% next to a credential word).
    const ent = shannonEntropy(token);
    // The sensitivity setting (low 4.0 / medium 3.5 / high 3.0 bits) scales that share too.
    const cap = o.minEntropy / 3.5 * Math.log2(token.length);
    const threshold = ctxBoost ? Math.min(o.minEntropyWithContext, 0.75 * cap) : Math.min(o.minEntropy, 0.85 * cap);
    if (ent < threshold) return null;
    let confidence = 0.62;
    if (ent >= 4) confidence += 0.12;
    else if (ent >= 3.5) confidence += 0.06;
    if (classes >= 4) confidence += 0.08;
    if (ctxBoost) confidence += 0.05;
    if (token.length >= 20) confidence += 0.04;
    confidence = Math.min(0.85, confidence);
    const id = isUrlValue ? "inline_credential" : "high_entropy_token";
    const type = isUrlValue ? "Inline Credential" : "High-Entropy Token";
    return {
      id,
      type,
      severity: "high",
      confidence,
      fullMatch: token,
      value: token,
      maskedValue: maskSecret(token),
      start,
      end,
      reason: `${type} (H=${ent.toFixed(2)} bits, ${classes} char classes)` + (ctxBoost ? " — credential keyword nearby" : "")
    };
  }
  function runStatisticalTier(text, opts = {}) {
    const o = { ...STAT_DEFAULTS, ...opts };
    if (!o.enabled) return [];
    const findings = [];
    const tokCandidates = tokenizeText(text);
    const qpCandidates = o.scanUrlQueryParams ? extractUrlQueryCandidates(text) : [];
    for (const { token, start, isUrlValue } of [...tokCandidates, ...qpCandidates]) {
      if (isUrlValue) {
        const f = scoreStatToken(text, token, start, true, o);
        if (f) findings.push(f);
        continue;
      }
      if (/^(?:https?:)?\/\//i.test(token)) continue;
      const whole = trimValueEnd(text, start, token);
      const glued = GLUED_LABEL_RE.exec(whole);
      const rest = glued && glued[2];
      const f = rest && scoreStatToken(text, rest, start + whole.length - rest.length, false, o) || scoreStatToken(text, whole, start, false, o);
      if (f) findings.push(f);
    }
    return findings;
  }
  var PLACEHOLDER_RE = /\{SC:\d{4}\}/g;
  function findSecrets(input, options = {}) {
    const maxChars = options.maxInputChars ?? 25e4;
    const text = input.length > maxChars ? input.slice(0, maxChars) : input;
    const minConf = options.includeLowConfidence ? 0 : 0.6;
    const raw = [];
    for (const rule of RULES) {
      rule.regex.lastIndex = 0;
      let m;
      while ((m = rule.regex.exec(text)) !== null) {
        const captured = m[rule.valueGroup] ?? m[0];
        const offsetInMatch = m[0].lastIndexOf(captured);
        const start = m.index + (offsetInMatch >= 0 ? offsetInMatch : 0);
        const value = rule.id === "private_key" ? captured : trimValueEnd(text, start, captured);
        const end = start + value.length;
        const fullMatch = value;
        if (rule.keyword && isLinkOrAddress(value)) continue;
        if (rule.minEntropy !== void 0 && shannonEntropy(value) < rule.minEntropy) continue;
        const allowWeakCliPassword = rule.id === "cli_password_flag" && /^password$/i.test(value);
        if (isPlaceholder(value) && !allowWeakCliPassword) continue;
        if (isUuidOrHash(value, rule.id)) continue;
        if (rule.validator && !rule.validator(value, fullMatch)) continue;
        const confidence = adjustConfidence(rule, value, fullMatch);
        if (confidence < minConf) continue;
        raw.push({
          id: rule.id,
          type: rule.type,
          severity: rule.severity,
          confidence,
          fullMatch,
          value,
          maskedValue: maskSecret(value),
          start,
          end,
          reason: rule.reason
        });
      }
    }
    for (const hit of runGenericKV(text)) {
      const { fullMatch, key, value, start, end } = hit;
      if (isPlaceholder(value) || isLinkOrAddress(value)) continue;
      if (isUuidOrHash(value, key)) continue;
      const ent = shannonEntropy(value);
      const keyLower = key.toLowerCase();
      const isPasswordKey = /passw|passwd|pwd/.test(keyLower);
      const minLen = isPasswordKey ? 4 : 8;
      if (value.length < minLen) continue;
      if (!isPasswordKey && ent < 3.5 && !hasMixedClasses(value) && value.length < 24) continue;
      let confidence = 0.6 + Math.min((ent - 3) * 0.1, 0.25);
      if (hasMixedClasses(value)) confidence += 0.07;
      if (value.length >= 32) confidence += 0.05;
      confidence = Math.max(0, Math.min(0.85, confidence));
      if (confidence < minConf) continue;
      raw.push({
        id: "generic_kv",
        type: "Sensitive Key/Value",
        severity: "medium",
        confidence,
        fullMatch,
        value,
        maskedValue: maskSecret(value),
        start,
        end,
        reason: `Key "${key}" assigned a high-entropy value`
      });
    }
    for (const hit of runLanguageAgnosticCredentials(text)) {
      const { fullMatch, label, value, start, end, confidence } = hit;
      if (confidence < minConf) continue;
      raw.push({
        id: "language_agnostic_credential",
        type: "Language-Agnostic Credential",
        severity: "medium",
        confidence,
        fullMatch,
        value,
        maskedValue: maskSecret(value),
        start,
        end,
        reason: `Standalone label "${label}" followed by a credential-shaped value`
      });
    }
    for (const f of runStatisticalTier(text, options.statisticalTier)) {
      if (f.confidence >= minConf) raw.push(f);
    }
    // Patterns the user switched off are dropped first: they must not hide an enabled one.
    const on = options.enabledIds && new Set(options.enabledIds);
    // Text secured before: "PIN: {SC:0001}" has four digits after PIN, "https://{SC:0001}@host" a credential.
    const placeholders = [...text.matchAll(PLACEHOLDER_RE)];
    return resolveOverlaps(raw.filter((f) => {
      if (on && !on.has(f.id === "inline_credential" ? "high_entropy_token" : f.id)) return false;
      if (placeholders.some((p) => p.index <= f.start && f.end <= p.index + p[0].length)) return false;
      const rest = f.value.replace(PLACEHOLDER_RE, " ");
      return rest === f.value || findSecrets(rest, options).length > 0;
    }));
  }
  return { findSecrets, maskSecret, shannonEntropy };
})();
