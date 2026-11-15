// The eight scenes, in story order. Times inside a scene are local seconds; cue(t, name, params) schedules a sound.
// Words come from i18n/<lang>.js (S); nothing user-visible is written here.
(function () {
  'use strict';
  const P = window.P, E = P.ease, el = P.el, esc = P.esc, tw = P.tw, clamp = P.clamp, lerp = P.lerp;
  const APP_ICON = '../source/icons/icon128.png';
  const SHARED = {};

  // ---------- shared pieces ----------
  function caption(root, num, title, sub) {
    const box = el(root, 'div', 'cap' + (num ? ' n' : ''));
    const badge = num ? el(box, 'div', 'badge', esc(num)) : null;
    const t = el(box, 'div', 't', esc(title)), s = sub ? el(box, 'div', 's', esc(sub)) : null;
    const w = num ? 1504 : 1600;
    P.fit(t, w, 62, 34);
    if (s) P.fit(s, w, 31, 22, 31 * 1.35 * 2 + 4);
    return (t_, t0, t1) => {
      if (badge) P.pop(badge, t_, t0, t1);
      P.show(t, t_, t0 + 0.08, t1);
      if (s) P.show(s, t_, t0 + 0.45, t1);
    };
  }

  const initials = (n) => { const w = n.trim().split(/\s+/); return (w.length > 1 ? w[0][0] + w[1][0] : n.slice(0, 2)).toUpperCase(); };

  function chat(root, S, x, y, w, h) {
    const C = S.chat;
    const win = el(root, 'div', 'win', '', `left:${x}px;top:${y}px;width:${w}px;height:${h}px`);
    win.innerHTML = `<div class="side"><div class="ws">${esc(C.workspace)}</div><div class="sh">${esc(C.channels_h)}</div>` +
      C.channels.map((c) => `<div class="ch${c === C.channel ? ' on' : ''}"># ${esc(c)}</div>`).join('') +
      `<div class="sh">${esc(C.direct_h)}</div>` + C.direct.map((n) => `<div class="ch">${esc(n)}</div>`).join('') +
      `</div><div class="main"><div class="hd"><b># ${esc(C.channel)}</b><span>${esc(C.topic)}</span></div><div class="msgs"></div>` +
      `<div class="comp"><div class="ctext"></div><div class="cbar"><div class="sendb">${esc(C.send)}</div></div></div></div>`;
    const q = (s) => win.querySelector(s), msgs = q('.msgs');
    return {
      win, msgs, ctext: q('.ctext'), comp: q('.comp'), sendb: q('.sendb'),
      add(who, color, time, html) {
        const m = el(msgs, 'div', 'msg', `<div class="av" style="background:${color}">${esc(initials(who))}</div><div style="min-width:0"><div class="who">${esc(who)}<i>${time}</i></div><div class="txt">${html}</div></div>`);
        m.style.boxSizing = 'border-box';
        return m;
      },
    };
  }
  // a message that slides into the history: height grows, text rises
  const grow = (m, h, t, t0) => {
    const p = tw(t, t0, 0.42, 'outCubic');
    m.style.height = (h * p).toFixed(1) + 'px';
    P.xf(m, { y: 24 * (1 - p), o: clamp((t - t0) / 0.25) });
  };

  // brand lock: SVG + the square grid it is assembled from (lock units: 400 x 440 box)
  function lockTargets() {
    const out = [];
    const inBody = (x, y) => {
      if (x < 50 || x > 350 || y < 190 || y > 420) return false;
      const cx = clamp(x, 108, 292), cy = clamp(y, 248, 362);
      return Math.hypot(x - cx, y - cy) <= 58;
    };
    const inHole = (x, y) => Math.hypot(x - 200, y - 285) < 38 || (y > 290 && y < 370 && Math.abs(x - 200) < 30);
    const inShackle = (x, y) => { const d = Math.hypot(x - 200, y - 150); return (y <= 150 && d >= 63 && d <= 117) || (y > 150 && y < 200 && (Math.abs(x - 110) <= 27 || Math.abs(x - 290) <= 27)); };
    for (let y = 43; y <= 413; y += 20) for (let x = 60; x <= 340; x += 20) {
      const sh = inShackle(x, y);
      if (sh || (inBody(x, y) && !inHole(x, y))) out.push({ x, y, sh, u: (x - 50) / 300 * 0.6 + (y - 33) / 390 * 0.4 });
    }
    // loose pixels on the left, as in the logo
    for (const [x, y, s] of [[18, 250, 34], [-22, 300, 24], [12, 346, 28], [-14, 392, 18], [30, 214, 16], [-48, 340, 14]]) out.push({ x, y, s, free: true, u: 0.02 + (y - 200) / 900 });
    return out;
  }
  const LOCK = lockTargets();

  function lockSvg(parent, cx, cy, sc, id) {
    const w = 400 * sc, h = 440 * sc;
    const box = el(parent, 'div', 'abs', `<svg viewBox="0 0 400 440" width="${w}" height="${h}" style="overflow:visible;display:block">` +
      `<defs><linearGradient id="lb${id}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#27b4ff"/><stop offset=".45" stop-color="#3b6cf6"/><stop offset="1" stop-color="#7c3aed"/></linearGradient>` +
      `<linearGradient id="ls${id}" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#3b8cff"/><stop offset="1" stop-color="#7b4cf2"/></linearGradient></defs>` +
      `<g class="shk"><path d="M110 205V150a90 90 0 0 1 180 0v55" fill="none" stroke="url(#ls${id})" stroke-width="54"/></g>` +
      `<rect x="50" y="190" width="300" height="230" rx="58" fill="url(#lb${id})"/>` +
      `<circle cx="200" cy="285" r="30" fill="#fff"/><path d="M186 300 176 362h48l-10-62z" fill="#fff"/></svg>`,
      `left:${cx - w / 2}px;top:${cy - h / 2}px;width:${w}px;height:${h}px;transform-origin:50% 60%`);
    return { box, shk: box.querySelector('.shk') };
  }

  // squares fly in from the screen and settle into the lock; afterwards the solid SVG takes over
  function drawLock(ctx, t, o) {
    const { cx, cy, sc, t0, lift, solid, bob, seed } = o;
    for (let i = 0; i < LOCK.length; i++) {
      const q = LOCK[i], r = P.rng(seed + i * 7), sx = r() * 1920, sy = r() * 1080;
      const delay = Math.hypot(sx - cx, sy - cy) / 2200 * 0.55 + r() * 0.25;
      const p = tw(t, t0 + delay, 0.85, 'outCubic');
      if (p <= 0) continue;
      const ty = cy + (q.y - 220 + (q.sh ? lift : 0)) * sc + bob;
      let tx = cx + (q.x - 200) * sc, fy = ty;
      if (q.free) { tx += Math.sin(t * 1.7 + i) * 5 * sc; fy += Math.cos(t * 1.3 + i) * 5 * sc; }
      const pos = P.arc({ x: sx, y: sy }, { x: tx, y: fy }, (r() - 0.5) * 300, p);
      const size = lerp(46, (q.s || 16) * sc, p), a = q.free ? 1 : 1 - solid;
      if (a <= 0.01) continue;
      ctx.fillStyle = P.brand(q.u, a * clamp(p * 3) * (q.free ? 0.9 : 1));
      ctx.beginPath(); ctx.roundRect(pos.x - size / 2, pos.y - size / 2, size, size, size * 0.24); ctx.fill();
    }
  }

  function canvas(root) {
    const cv = el(root, 'canvas', 'abs'); cv.width = 1920; cv.height = 1080; cv.style.cssText = 'left:0;top:0';
    return cv.getContext('2d');
  }

  // glass cards around the shrunken chat window (hook: the secret everywhere; sent: only placeholders)
  const CARD_ICONS = ['clock', 'search', 'devices', 'database', 'bell'];
  function cards(root, S, cx, cy, good) {
    const pos = [[cx - 800, cy - 170], [cx - 800, cy + 60], [cx + 500, cy - 170], [cx + 500, cy + 60], [cx - 150, cy + 250]];
    const svg = el(null, 'div', 'links', `<svg width="1920" height="1080">${pos.map(() => '<line stroke="rgba(160,180,255,.45)" stroke-width="2.5" stroke-dasharray="7 9"/>').join('')}</svg>`);
    root.prepend(svg);
    const lines = [...svg.querySelectorAll('line')];
    const list = pos.map(([x, y], i) => {
      const c = el(root, 'div', 'card ' + (good ? 'good' : 'bad'), '', `left:${x}px;top:${y}px`);
      const row = el(c, 'div', 'row', `${P.icon(CARD_ICONS[i], 32, good ? '#8fa6ff' : '#ff9ea3')}<span>${esc(S.hook_cards[i] || '')}</span>`);
      row.lastChild.style.whiteSpace = 'nowrap';
      P.fit(row.lastChild, 210, 26, 16);
      el(c, 'div', 'val', good ? `<span>{SC:0001}</span>${P.icon('check', 26, '#4ade80', 3)}` : esc(S.secrets.password));
      return { c, x: x + 150, y: y + 65 };
    });
    return (t, t0) => list.forEach((k, i) => {
      const p = tw(t, t0 + i * 0.16, 0.75, 'settle'), q = clamp((t - t0 - i * 0.16) / 0.12);
      const at = P.arc({ x: cx, y: cy }, { x: k.x, y: k.y }, -80, Math.min(p, 1));
      P.xf(k.c, { x: at.x - k.x, y: at.y - k.y, s: 0.3 + 0.7 * p, o: q });
      const ln = lines[i], lp = clamp(p);
      ln.setAttribute('x1', cx); ln.setAttribute('y1', cy);
      ln.setAttribute('x2', lerp(cx, k.x, lp)); ln.setAttribute('y2', lerp(cy, k.y, lp));
      ln.style.opacity = q;
      ln.style.strokeDashoffset = -t * 30;
    });
  }

  const scramble = (s, seed, keep = 0) => {
    const r = P.rng(seed), A = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789+/=';
    return [...s].map((c, i) => (i < keep || c === ' ' || c === '\n' ? c : A[Math.floor(r() * A.length)])).join('');
  };
  const hex = (seed, n) => { const r = P.rng(seed); let s = ''; for (let i = 0; i < n; i++) s += '0123456789abcdef'[Math.floor(r() * 16)] + (i % 4 === 3 ? ' ' : ''); return s.trim(); };

  // =====================================================================================
  // 1. HOOK — a password typed into a chat is copied everywhere
  // =====================================================================================
  {
    let c, m2, m3, h2, h3, ty, twrap, phd, pw, cardsAt, head, sub;
    P.scene({
      id: 'hook', dur: 8,
      build(root, S, cue) {
        const C = S.chat;
        c = chat(root, S, 210, 170, 1500, 740);
        c.add(C.sam, '#e07a3f', '10:41', esc(C.m_sam));
        m2 = c.add(C.alex, '#3d8be0', '10:42', esc(C.m_alex_short));
        m3 = c.add(C.you, '#7650e0', '10:43', `${esc(C.l_password)} <span class="sec pw">${esc(S.secrets.password)}</span>`);
        h2 = m2.offsetHeight; h3 = m3.offsetHeight;
        pw = m3.querySelector('.pw'); pw.style.borderRadius = '6px'; pw.style.padding = '0 4px';
        phd = el(c.ctext, 'span', 'phd', esc(C.placeholder));
        twrap = el(c.ctext, 'span');
        const lab = C.l_password + ' ', cps = lab.length / 0.55;
        ty = P.typer(twrap, [{ text: lab, t0: 1.35, cps }, { text: S.secrets.password, cls: 'sec', t0: 2.05 }], cue);
        cardsAt = cards(root, S, 960, 430, false);
        head = el(root, 'div', 'lead', esc(S.hook_title), 'top:850px;font-weight:800;color:#fff;white-space:nowrap');
        P.fit(head, 1600, 64, 36);
        sub = el(root, 'div', 'lead', esc(S.hook_sub), 'top:938px');
        P.fit(sub, 1600, 34, 22, 90);
        cue(0.8, 'pop', { note: 'A5' }); cue(2.7, 'enter'); cue(2.75, 'send');
        cue(3.15, 'warn'); cue(3.7, 'whoosh', { dur: 0.8 });
        for (let i = 0; i < 5; i++) cue(4.25 + i * 0.16 + 0.3, 'pop', { note: ['E5', 'G5', 'A5', 'C6', 'E6'][i], gain: 0.6 });
      },
      update(t) {
        const a = tw(t, 0, 0.8, 'settle'), shrink = tw(t, 3.7, 0.95, 'glide');
        P.xf(c.win, { y: 70 * (1 - a) - 110 * shrink, s: (0.96 + 0.04 * a) * lerp(1, 0.62, shrink), o: clamp(t / 0.35) });
        grow(m2, h2, t, 0.8);
        grow(m3, h3, t, 2.75);
        const typing = t >= 1.3 && t < 2.7;
        twrap.style.display = typing ? '' : 'none';
        phd.style.display = typing ? 'none' : '';
        ty.set(t, typing);
        const warn = tw(t, 3.15, 0.3), pulse = warn * (0.75 + 0.25 * Math.sin((t - 3.15) * 9));
        pw.style.background = `rgba(229,72,77,${0.18 * warn})`;
        pw.style.boxShadow = `0 0 0 ${3 * pulse}px rgba(229,72,77,${0.8 * pulse})`;
        cardsAt(t, 4.25);
        P.show(head, t, 4.75, null, { s: 0.96 });
        P.show(sub, t, 5.3);
      },
    });
  }

  // =====================================================================================
  // 2. REVEAL — pixels assemble the lock; the name
  // =====================================================================================
  {
    let ctx, lk, glow, ring, name, sub;
    const CX = 960, CY = 370, SC = 0.9;
    P.scene({
      id: 'reveal', dur: 4, wipe: { x: 960, y: 430 },
      build(root, S, cue) {
        glow = el(root, 'div', 'glow', '', `left:${CX - 420}px;top:${CY - 420}px;width:840px;height:840px`);
        ctx = canvas(root);
        lk = lockSvg(root, CX, CY, SC, 'r');
        ring = el(root, 'div', 'abs', '', `left:${CX - 260}px;top:${CY - 260}px;width:520px;height:520px;border-radius:50%;border:4px solid rgba(150,170,255,.8)`);
        name = el(root, 'div', 'name', esc(S.reveal_name), 'top:628px');
        P.fit(name, 1600, 112, 56);
        sub = el(root, 'div', 'lead', esc(S.reveal_sub), 'top:788px');
        P.fit(sub, 1600, 42, 26, 120);
        cue(0, 'impact'); cue(1.75, 'lock'); cue(1.8, 'chime', { notes: ['E5', 'A5', 'C6'] });
      },
      update(t) {
        ctx.clearRect(0, 0, 1920, 1080);
        const solid = tw(t, 1.25, 0.35, 'inOutSine'), click = tw(t, 1.75, 0.12, 'inCubic');
        const lift = -26 * (1 - click), bob = Math.sin((t - 2) * 1.6) * 6 * tw(t, 2, 0.8, 'inOutSine');
        drawLock(ctx, t, { cx: CX, cy: CY, sc: SC, t0: 0.05, lift, solid, bob, seed: 11 });
        const squash = t > 1.87 ? Math.exp(-(t - 1.87) * 9) * Math.sin((t - 1.87) * 30) : 0;
        P.xf(lk.box, { y: bob, o: solid, sx: 1 + 0.03 * squash, sy: 1 - 0.04 * squash });
        lk.shk.setAttribute('transform', `translate(0 ${lift.toFixed(2)})`);
        const r = clamp((t - 1.87) / 0.7);
        P.xf(ring, { s: 0.6 + 0.7 * E.outCubic(r), o: t > 1.87 ? (1 - r) * 0.8 : 0 });
        P.xf(glow, { s: 0.8 + 0.2 * solid + 0.06 * Math.sin(t * 2.4), o: 0.25 + 0.6 * solid });
        P.show(name, t, 2.0, null, { s: 0.94, blur: 16 });
        P.show(sub, t, 2.45);
      },
    });
  }

  // =====================================================================================
  // 3. CATCH — typing secrets; detection; Enter is held back; the dialog; Secure & Send
  // =====================================================================================
  {
    let cap, c, ty, phd, marks, tags, key, pulses, dim, dlg, items, prog, progH, spin, secBtn, ptr, ptrTo, others;
    const PASTES = [];
    P.scene({
      id: 'catch', dur: 10, wipe: { dir: 1 },
      build(root, S, cue) {
        const C = S.chat, U = S.ui, X = S.secrets;
        cap = caption(root, '1', S.catch_title, S.catch_sub);
        c = chat(root, S, 210, 250, 1500, 740);
        c.add(C.sam, '#e07a3f', '10:41', esc(C.m_sam));
        c.add(C.alex, '#3d8be0', '10:42', esc(C.m_alex));
        phd = el(c.ctext, 'span', 'phd', esc(C.placeholder));
        // type the words, paste the secrets
        const segs = []; let tt = 0.9;
        const type = (text) => { const cps = 26; segs.push({ text, t0: tt, cps }); tt += text.length / cps + 0.1; };
        const paste = (text) => { segs.push({ text, cls: 'sec', t0: tt }); PASTES.push(tt); tt += 0.32; };
        type(C.here + '\n' + C.l_password + ' '); paste(X.password);
        type('\n' + C.l_token + ' '); paste(X.token);
        type('\n' + C.l_db + ' '); paste(X.db);
        ty = P.typer(c.ctext, segs, cue);
        // detection marks + tags, measured on the laid-out (still invisible) text
        const box = P.rect(c.ctext), secs = ty.parts.filter((p) => p.s.cls === 'sec');
        const types = [U.t_password, U.t_token, U.t_db];
        marks = []; tags = [];
        secs.forEach((p, i) => {
          const r = P.rect(p.off);
          const m = el(c.ctext, 'div', 'mark', '', `left:${r.x - box.x - 5}px;top:${r.y - box.y}px;width:${r.w + 10}px;height:${r.h}px;background:rgba(229,72,77,.14);border-bottom:3px solid #e5484d;transform-origin:0 50%`);
          const beam = el(c.ctext, 'div', 'mark', '', `left:${r.x - box.x - 5}px;top:${r.y - box.y - 6}px;width:8px;height:${r.h + 12}px;background:linear-gradient(90deg,transparent,#7fe3ff,transparent)`);
          const tg = el(c.ctext, 'div', 'tag', esc(types[i]), `left:${r.x - box.x + r.w + 18}px;top:${r.y - box.y + r.h / 2 - 17}px`);
          marks.push({ m, beam, w: r.w + 10, t0: PASTES[i] + 0.08 }); tags.push(tg);
          cue(PASTES[i] + 0.38, 'detect', { note: ['E6', 'G6', 'B6'][i] });
        });
        // Enter is pressed and held back
        const sr = P.rect(c.sendb);
        key = el(root, 'div', 'key', `${esc(S.enter_key)} <span style="font-size:34px">⏎</span>`, `left:${sr.x - 250}px;top:${sr.y - 12}px`);
        pulses = [0, 1].map(() => el(root, 'div', 'shieldpulse', '', `left:${sr.cx - 70}px;top:${sr.cy - 70}px`));
        cue(4.15, 'enter'); cue(4.25, 'block');
        // the extension's dialog (real markup and strings, 1.5x)
        dim = el(c.win, 'div', 'dim');
        dlg = el(root, 'div', 'dlg');
        dlg.innerHTML = `<div class="dh"><img src="${APP_ICON}" alt=""><div class="tt"><h2>${esc(U.dlg_title)}</h2><p class="sub">${esc(U.dlg_sub)}</p></div><div class="dx">${P.icon('x', 27, '#566074')}</div></div>` +
          `<div class="db"><div class="list">${[[U.t_password, X.m_password], [U.t_token, X.m_token], [U.t_db, X.m_db]].map(([a, b]) =>
            `<div class="it"><div class="cb">${P.icon('check', 20, '#fff', 3.2)}</div><div style="min-width:0"><div class="ty">${esc(a)}</div><div class="va">${esc(b)}</div></div></div>`).join('')}</div>` +
          `<div class="ttl"><span>${esc(U.ttl)}</span><div class="seg"><span>12h</span><span class="on">24h</span></div></div>` +
          `<div class="prog"><div><div class="spin"></div>${esc(U.encrypting)}</div></div></div>` +
          `<div class="ft"><div class="btn ghost">${esc(U.cancel)}</div><div class="sp"></div><div class="btn warn">${esc(U.as_is)}</div><div class="btn prim">${P.icon('lock', 22, '#fff', 2.4)}${esc(U.secure)}</div></div>`;
        prog = dlg.querySelector('.prog'); progH = prog.offsetHeight; spin = dlg.querySelector('.spin');
        prog.style.height = '0px'; prog.style.marginTop = '-16px';
        dlg.style.left = (1920 - 780) / 2 + 'px';
        dlg.style.top = Math.round(250 + (740 - dlg.offsetHeight - progH) / 2) + 'px';
        items = [...dlg.querySelectorAll('.it')];
        SHARED.items = items.map((it) => P.rect(it));
        others = [dlg.querySelector('.dh'), dlg.querySelector('.ttl'), prog, dlg.querySelector('.ft')];
        secBtn = dlg.querySelector('.btn.prim');
        ptrTo = P.rect(secBtn);
        ptr = P.pointer(root);
        cue(4.55, 'pop', { note: 'C5' });
        items.forEach((_, i) => cue(4.85 + i * 0.13, 'check', { i }));
        cue(7.2, 'click');
      },
      update(t) {
        cap(t, 0.15, 9.0);
        const a = tw(t, 0, 0.75, 'settle'), out = tw(t, 8.9, 0.6, 'inOutSine');
        P.xf(c.win, { y: 60 * (1 - a), s: 0.97 + 0.03 * a, o: clamp(t / 0.35) * (1 - out) });
        const typing = t >= 0.85;
        phd.style.display = typing ? 'none' : '';
        ty.set(t, typing && t < 4.1);
        marks.forEach((k, i) => {
          const p = tw(t, k.t0, 0.3, 'inOutSine');
          P.xf(k.m, { sx: p, o: p > 0 ? 1 : 0 });
          P.xf(k.beam, { x: k.w * p, o: p > 0 && p < 1 ? 1 : 0 });
          P.pop(tags[i], t, k.t0 + 0.3);
        });
        // Enter + block
        P.pop(key, t, 3.85, 4.6);
        key.style.boxShadow = t > 4.1 && t < 4.35 ? '0 2px 0 #9aa3b8, 0 10px 24px rgba(0,0,0,.4)' : '';
        if (t > 4.1 && t < 4.35) key.style.transform += ' translateY(6px)';
        pulses.forEach((p, i) => { const r = clamp((t - 4.25 - i * 0.16) / 0.6); P.xf(p, { s: 0.4 + 1.2 * E.outCubic(r), o: r > 0 && r < 1 ? (1 - r) : 0 }); });
        const flash = t > 4.25 ? Math.exp(-(t - 4.25) * 4) : 0;
        c.comp.style.borderColor = flash > 0.02 ? `rgba(111,140,255,${0.4 + 0.6 * flash})` : '';
        c.comp.style.boxShadow = flash > 0.02 ? `0 0 0 ${6 * flash}px rgba(111,140,255,.35)` : '';
        dim.style.opacity = tw(t, 4.45, 0.3);
        // dialog
        const d = tw(t, 4.55, 0.55, 'settle');
        P.xf(dlg, { y: 30 * (1 - d), s: 0.96 + 0.04 * d, o: clamp((t - 4.55) / 0.18) });
        items.forEach((it, i) => P.xf(it, { x: 30 * (1 - tw(t, 4.75 + i * 0.13, 0.5, 'settle')), o: clamp((t - 4.75 - i * 0.13) / 0.2) }));
        // pointer → Secure & Send
        const mv = tw(t, 6.0, 0.95, 'glide'), press = t > 7.1 && t < 7.3 ? 1 : 0;
        const at = P.arc({ x: 1560, y: 1040 }, { x: ptrTo.x + ptrTo.w * 0.55, y: ptrTo.y + ptrTo.h * 0.55 }, -60, mv);
        ptr.set(at.x, at.y, clamp((t - 5.95) / 0.25) * (1 - tw(t, 8.0, 0.4)), press, t >= 7.2 ? t - 7.2 : -1);
        secBtn.style.transform = press ? 'scale(.96)' : '';
        secBtn.style.background = t > 7.1 ? '#2449c4' : '';
        const pg = tw(t, 7.4, 0.35, 'outCubic');
        prog.style.height = (progH * pg).toFixed(1) + 'px';
        prog.style.marginTop = (-16 * (1 - pg)).toFixed(1) + 'px';
        spin.style.transform = `rotate(${t * 520}deg)`;
        // hand over to the next scene: everything fades except the three items
        const keep = 1 - out;
        dlg.style.background = `rgba(255,255,255,${keep})`;
        dlg.style.borderColor = `rgba(225,228,236,${keep})`;
        dlg.style.boxShadow = `0 36px 96px rgba(0,0,0,${0.45 * keep})`;
        others.forEach((e) => { e.style.opacity = keep; });
      },
    });
  }

  // =====================================================================================
  // 4. ENCRYPT — AES-256-GCM in the browser; ciphertext to the server; the key stays in the link
  // =====================================================================================
  {
    let cap, ctx, panels, node, nlabel, chips, slots, cpill, ipill, kpill, store, cipher, conly, bar, parts, brk, callout, idlab, flash;
    const NODE = { x: 900, y: 525 }, STORE = { x: 1525, y: 490 };
    const TGT = (i) => ({ x: 200, y: 372 + i * 96 });
    const ARRIVE = (i) => 1.55 + i * 0.32;
    P.scene({
      id: 'encrypt', dur: 8,
      build(root, S, cue) {
        const U = S.ui, X = S.secrets;
        cap = caption(root, '2', S.encrypt_title, S.encrypt_sub);
        panels = [
          el(root, 'div', 'panel', `<div class="ph2"><div class="dots"><i></i><i></i><i></i></div>${esc(S.encrypt_browser)}</div>`, 'left:160px;top:270px;width:1000px;height:470px'),
          el(root, 'div', 'panel', `<div class="ph2">${P.icon('server', 30, '#9fb2ff')}<span>${esc(S.encrypt_server)}</span></div>`, 'left:1290px;top:270px;width:470px;height:470px'),
        ];
        P.fit(panels[1].querySelector('span'), 360, 27, 18);
        store = el(root, 'div', 'store', '', 'left:1322px;top:368px;width:406px;height:244px');
        cipher = el(root, 'div', 'cipher', '', 'left:1350px;top:420px');
        el(store, 'div', 'abs', P.icon('lock', 30, '#9fb2ff'), 'left:20px;top:16px');
        conly = el(root, 'div', 'chipl', `${P.icon('check', 22, '#4ade80', 3)}${esc(S.encrypt_cipher)}`, 'left:1322px;top:648px');
        ctx = canvas(root);
        node = el(root, 'div', 'node', P.icon('lock', 84, '#fff', 2.2), `left:${NODE.x - 95}px;top:${NODE.y - 95}px`);
        nlabel = el(root, 'div', 'nlabel', 'AES-256-GCM');
        nlabel.style.left = NODE.x - nlabel.offsetWidth / 2 + 'px'; nlabel.style.top = NODE.y + 120 + 'px';
        flash = el(root, 'div', 'abs', '', `left:${NODE.x - 150}px;top:${NODE.y - 150}px;width:300px;height:300px;border-radius:50%;border:4px solid rgba(190,170,255,.9)`);
        // the three items from the dialog
        const vals = [[U.t_password, X.m_password], [U.t_token, X.m_token], [U.t_db, X.m_db]];
        chips = SHARED.items.map((r, i) => {
          const e = el(root, 'div', 'it', `<div class="cb">${P.icon('check', 20, '#fff', 3.2)}</div><div style="min-width:0"><div class="ty">${esc(vals[i][0])}</div><div class="va">${esc(vals[i][1])}</div></div>`,
            `position:absolute;left:${r.x}px;top:${r.y}px;width:${r.w}px;height:${r.h}px;transform-origin:0 0`);
          return { e, r, va: e.querySelector('.va'), val: vals[i][1] };
        });
        // what stays in the message: placeholders where the secrets were
        slots = [0, 1, 2].map((i) => el(root, 'div', 'chipl', `${P.icon('lock', 20, '#c4b5fd', 2.4)}{SC:000${i + 1}}`, `left:${TGT(i).x}px;top:${TGT(i).y + 4}px;font-family:'Roboto Mono',monospace`));
        // link bar
        const host = `https://${X.host}/`;
        bar = el(root, 'div', 'linkbar', `${P.icon('link', 34, '#2d5bf0', 2.4)}<span><span class="u-h">${esc(host)}</span><span class="u-id">?p=${esc(X.id)}</span><span class="u-key">#${esc(X.key)}</span></span>`, 'left:160px;top:800px;width:1600px;height:108px;box-sizing:border-box');
        P.fit(bar, 1600, 27, 16);
        parts = { id: bar.querySelector('.u-id'), key: bar.querySelector('.u-key') };
        const ri = P.rect(parts.id), rk = P.rect(parts.key);
        idlab = el(root, 'div', 'chipl', esc(S.encrypt_id), 'top:752px;padding:8px 14px;font-size:20px');
        idlab.style.left = ri.cx - idlab.offsetWidth / 2 + 'px';
        brk = el(root, 'div', 'brk', '', `left:${rk.x}px;top:918px;width:${rk.w}px;transform-origin:50% 0`);
        callout = el(root, 'div', 'callout', `${P.icon('key', 26, '#c4b5fd', 2.4)} ${esc(S.encrypt_key)}`, 'top:946px');
        callout.style.left = clamp(rk.cx - callout.offsetWidth / 2, 160, 1760 - callout.offsetWidth) + 'px';
        // packets
        cpill = el(root, 'div', 'pill', `${P.icon('lock', 22, '#fff', 2.6)}${hex(5, 8)}…`);
        ipill = el(root, 'div', 'pill', `?p=${esc(X.id.slice(0, 6))}…`);
        kpill = el(root, 'div', 'pill', `${P.icon('key', 22, '#fff', 2.6)}#${esc(X.key.slice(0, 5))}…`);
        SHARED.parts = { ri, rk };
        cue(0.05, 'whoosh', { dur: 0.7 });
        cue(1.1, 'digital', { dur: 1.3 });
        [0, 1, 2].forEach((i) => cue(ARRIVE(i), 'pop', { note: ['A4', 'C5', 'E5'][i], gain: 0.7 }));
        cue(2.35, 'lock'); cue(2.5, 'whoosh', { dur: 0.8 }); cue(3.3, 'ping', { note: 'E6' });
        cue(3.6, 'whoosh', { dur: 0.6 }); cue(4.2, 'tick'); cue(4.3, 'whoosh', { dur: 0.6 }); cue(4.9, 'ping', { note: 'A6' });
        cue(5.15, 'pop', { note: 'E5', gain: 0.5 });
      },
      update(t) {
        cap(t, 0.15);
        ctx.clearRect(0, 0, 1920, 1080);
        panels.forEach((p, i) => P.show(p, t, 0.1 + i * 0.12, null, { dy: 40, blur: 6 }));
        P.show(store, t, 0.35, null, { blur: 0 });
        P.pop(node, t, 0.45);
        P.show(nlabel, t, 0.65);
        // items glide to the column, then fly into the cipher node
        chips.forEach((k, i) => {
          const g = tw(t, i * 0.07, 0.9, 'glide'), T0 = TGT(i);
          let x = lerp(k.r.x, T0.x, g), y = lerp(k.r.y, T0.y, g), s = lerp(1, 0.6, g), o = 1;
          const f = tw(t, ARRIVE(i) - 0.45, 0.45, 'inCubic');
          if (f > 0) {
            const at = P.arc({ x: T0.x, y: T0.y }, { x: NODE.x - 60, y: NODE.y - 20 }, -40, f);
            x = at.x; y = at.y; s = lerp(0.6, 0.18, f); o = 1 - tw(t, ARRIVE(i) - 0.1, 0.12);
          }
          P.xf(k.e, { x: x - k.r.x, y: y - k.r.y, s, o });
          P.pop(slots[i], t, ARRIVE(i) - 0.3);
          k.va.textContent = f > 0 ? scramble(k.val, Math.floor(t * 24) + i * 99) : k.val;
          // pixel burst sucked into the node
          const b = (t - ARRIVE(i) + 0.08) / 0.5;
          if (b > 0 && b < 1) for (let j = 0; j < 26; j++) {
            const r = P.rng(i * 500 + j), ang = r() * 6.283 + b * 2.2, rad = (60 + r() * 140) * (1 - E.outCubic(b)), sz = 4 + r() * 10 * (1 - b);
            ctx.fillStyle = P.brand(r(), 1 - b);
            ctx.beginPath(); ctx.roundRect(NODE.x + Math.cos(ang) * rad - sz / 2, NODE.y + Math.sin(ang) * rad - sz / 2, sz, sz, sz * 0.25); ctx.fill();
          }
        });
        const hit = [0, 1, 2].reduce((m, i) => Math.max(m, t > ARRIVE(i) ? Math.exp(-(t - ARRIVE(i)) * 8) : 0), 0);
        const lockHit = t > 2.35 ? Math.exp(-(t - 2.35) * 5) : 0;
        node.style.transform += ` scale(${1 + 0.08 * hit + 0.1 * lockHit + 0.02 * Math.sin(t * 3)})`;
        const fr = clamp((t - 2.35) / 0.6);
        P.xf(flash, { s: 0.6 + 0.8 * E.outCubic(fr), o: t > 2.35 ? 1 - fr : 0 });
        // ciphertext → server
        const pc = tw(t, 2.5, 0.8, 'inOutCubic'), cat = P.arc({ x: NODE.x, y: NODE.y }, STORE, -300, pc);
        P.xf(cpill, { x: cat.x - 90, y: cat.y - 22, o: t > 2.45 && pc < 1 ? 1 : 0, s: 0.8 + 0.2 * Math.sin(pc * Math.PI) });
        const st = tw(t, 3.3, 0.4);
        cipher.textContent = [0, 1, 2, 3].map((l) => hex(Math.floor(t * 8) * 7 + l * 131, 16)).join('\n');
        P.xf(cipher, { o: st * 0.95, blur: (1 - st) * 6 });
        store.style.borderStyle = st > 0.5 ? 'solid' : 'dashed';
        store.style.background = `rgba(59,108,246,${0.12 * st})`;
        P.pop(conly, t, 3.5);
        // link: host first, then the note ID from the server, then the key from the browser
        P.show(bar, t, 2.7, null, { dy: 40 });
        const pi = tw(t, 3.6, 0.6, 'inOutCubic'), ia = P.arc(STORE, { x: SHARED.parts.ri.cx, y: SHARED.parts.ri.cy }, -160, pi);
        P.xf(ipill, { x: ia.x - 80, y: ia.y - 22, o: t > 3.55 && pi < 1 ? 1 : 0 });
        const pk = tw(t, 4.3, 0.6, 'inOutCubic'), ka = P.arc(NODE, { x: SHARED.parts.rk.cx, y: SHARED.parts.rk.cy }, 80, pk);
        P.xf(kpill, { x: ka.x - 80, y: ka.y - 22, o: t > 4.25 && pk < 1 ? 1 : 0 });
        parts.id.style.opacity = tw(t, 4.15, 0.2);
        parts.key.style.opacity = tw(t, 4.85, 0.2);
        const kg = t > 4.9 ? 0.5 + 0.5 * Math.sin((t - 4.9) * 3) : 0;
        parts.key.style.textShadow = kg ? `0 0 ${12 * kg}px rgba(124,58,237,.6)` : '';
        P.pop(idlab, t, 4.25);
        P.xf(brk, { sx: tw(t, 5.1, 0.35, 'outCubic'), o: t > 5.1 ? 1 : 0 });
        P.show(callout, t, 5.25);
      },
    });
  }

  // =====================================================================================
  // 5. SENT — what the chat stores: placeholders and a one-time link
  // =====================================================================================
  {
    let cap, c, m3, h3, phs, lnk, cardsAt, ptr, click;
    const SH = 0.62, CY = 600;
    P.scene({
      id: 'sent', dur: 6, wipe: { x: 960, y: 855 },
      build(root, S, cue) {
        const C = S.chat, X = S.secrets;
        cap = caption(root, '3', S.sent_title, S.sent_sub);
        c = chat(root, S, 210, 250, 1500, 740);
        c.add(C.sam, '#e07a3f', '10:41', esc(C.m_sam));
        c.add(C.alex, '#3d8be0', '10:42', esc(C.m_alex));
        const url = `https://${X.host}/?p=${X.id}#${X.key}`;
        m3 = c.add(C.you, '#7650e0', '10:43', `${esc(C.here)}\n${esc(C.l_password)} <span class="ph">{SC:0001}</span>\n${esc(C.l_token)} <span class="ph">{SC:0002}</span>\n${esc(C.l_db)} <span class="ph">{SC:0003}</span>\n${esc(S.ui.footer)} <span class="lnk">${esc(url)}</span>`);
        h3 = m3.offsetHeight;
        el(c.ctext, 'span', 'phd', esc(C.placeholder));
        phs = [...m3.querySelectorAll('.ph')];
        lnk = m3.querySelector('.lnk');
        // where the link lands once the window has shrunk
        const first = lnk.getClientRects()[0], stg = P.stage.getBoundingClientRect();
        const lx = (first.left - stg.left) / P.k + 60, ly = (first.top - stg.top) / P.k + first.height / P.k / 2;
        click = { x: 960 + (lx - 960) * SH, y: CY + (ly - 620) * SH };
        P.info('read').wipe = { x: click.x, y: click.y };
        cardsAt = cards(root, S, 960, CY, true);
        ptr = P.pointer(root);
        cue(0.35, 'send');
        phs.forEach((_, i) => cue(0.9 + i * 0.18, 'pop', { note: ['C6', 'E6', 'G6'][i], gain: 0.6 }));
        cue(1.5, 'ping', { note: 'C7' }); cue(2.3, 'whoosh', { dur: 0.9 });
        for (let i = 0; i < 5; i++) cue(3.2 + i * 0.16 + 0.3, 'pop', { note: ['C5', 'E5', 'G5', 'C6', 'E6'][i], gain: 0.55 });
        cue(5.45, 'click');
      },
      update(t) {
        cap(t, 0.2);
        const shrink = tw(t, 2.3, 0.95, 'glide');
        P.xf(c.win, { y: (CY - 620) * shrink, s: lerp(1, SH, shrink) });
        grow(m3, h3, t, 0.35);
        phs.forEach((p, i) => {
          const k = t > 0.9 + i * 0.18 ? Math.exp(-(t - 0.9 - i * 0.18) * 5) : 0;
          p.style.transform = `scale(${1 + 0.25 * k})`;
          p.style.boxShadow = k > 0.02 ? `0 0 0 ${5 * k}px rgba(45,91,240,.3)` : '';
        });
        const u = tw(t, 1.5, 0.4);
        lnk.style.textDecoration = `underline 2px rgba(45,91,240,${u})`;
        lnk.style.textUnderlineOffset = '4px';
        lnk.style.background = t > 5.35 ? 'rgba(45,91,240,.15)' : '';
        cardsAt(t, 3.2);
        const mv = tw(t, 4.5, 0.85, 'glide');
        const at = P.arc({ x: 1500, y: 1040 }, click, -40, mv);
        ptr.set(at.x, at.y, clamp((t - 4.45) / 0.2), t > 5.35 && t < 5.55 ? 1 : 0, t >= 5.45 ? t - 5.45 : -1);
      },
    });
  }

  // =====================================================================================
  // 6. READ ONCE — the recipient opens the link; the server copy burns; a second open finds nothing
  // =====================================================================================
  {
    let cap, ctx, sn, gate, note, box, destroyed, panel, scard, scipher, has, gone, ptr, btn, ptrTo, pk, again, alab, noteText;
    const CARD = { x: 1322, y: 362, w: 406, h: 200 };
    P.scene({
      id: 'read', dur: 8, wipe: { x: 960, y: 540 },
      build(root, S, cue) {
        const U = S.ui, X = S.secrets;
        cap = caption(root, '4', S.read_title, S.read_sub);
        const head = `<div class="snh"><span>${P.icon('lock', 28, '#6d4fd8', 2.4)}SecNote</span><span class="online"><i></i>online</span></div>`;
        sn = el(root, 'div', 'sn', head, 'left:160px;top:250px;width:1060px;height:730px');
        gate = el(sn, 'div', 'bub warnb', `<div class="bi">${P.icon('lock', 24, '#6d4fd8', 2.4)}</div><h3>${esc(U.gate_title)}</h3><p>${esc(U.gate_warn)}</p><div class="acts"><div class="sbtn prim">${esc(U.gate_reveal)}</div><div class="sbtn">${esc(U.gate_cancel)}</div></div>`, 'top:110px');
        noteText = `SC:0001 [${U.t_password}]: ${X.password}\nSC:0002 [${U.t_token}]: ${X.token}\nSC:0003 [${U.t_db}]: ${X.db}`;
        note = el(sn, 'div', 'bub', `<div class="bi">${P.icon('lock', 24, '#6d4fd8', 2.4)}</div><div style="font-size:22px">${esc(U.note_title)}</div><div class="notebox"></div><div class="acts"><div class="sbtn">${esc(U.note_copy)}</div><div class="sbtn red">${P.icon('flame', 22, '#c0262d', 2.2)}${esc(U.note_burn)}</div></div><p style="margin-top:14px;font-size:18px">${esc(U.note_destroyed)}</p>`, 'top:110px');
        box = note.querySelector('.notebox'); box.textContent = noteText;
        destroyed = note.querySelector('p');
        btn = gate.querySelector('.sbtn.prim');
        ptrTo = P.rect(btn);
        // server
        panel = el(root, 'div', 'panel', `<div class="ph2">${P.icon('server', 30, '#9fb2ff')}<span>${esc(S.encrypt_server)}</span></div>`, 'left:1290px;top:270px;width:470px;height:420px');
        P.fit(panel.querySelector('span'), 360, 27, 18);
        scard = el(root, 'div', 'store', `<div class="abs" style="left:20px;top:16px">${P.icon('lock', 30, '#9fb2ff')}</div>`, `left:${CARD.x}px;top:${CARD.y}px;width:${CARD.w}px;height:${CARD.h}px;border-style:solid;background:rgba(59,108,246,.12)`);
        scipher = el(scard, 'div', 'cipher', '', 'left:28px;top:60px');
        has = el(root, 'div', 'chipl', `${P.icon('lock', 22, '#9fb2ff', 2.4)}${esc(S.read_server_has)}`, 'left:1322px;top:600px');
        gone = el(root, 'div', 'chipl', `${P.icon('flame', 22, '#ff9b5e', 2.4)}${esc(S.read_server_gone)}`, 'left:1322px;top:600px;background:rgba(255,120,60,.16);border-color:rgba(255,150,90,.45)');
        ctx = canvas(root);
        pk = el(root, 'div', 'pill', `${P.icon('lock', 22, '#fff', 2.6)}${hex(5, 8)}…`);
        // the same link again
        alab = el(root, 'div', 'again', esc(S.read_again), 'left:330px;top:520px');
        again = el(root, 'div', 'sn', head + `<div class="bub" style="top:100px"><div class="bi" style="background:#fde8e8;color:#c0262d">${P.icon('gone', 26, '#c0262d', 2.4)}</div><h3>${esc(U.burned_title)}</h3><p>${esc(U.burned_sub)}</p></div>`, 'left:330px;top:580px;width:960px;height:270px');
        ptr = P.pointer(root);
        cue(1.65, 'click'); cue(1.8, 'whoosh', { dur: 0.5 }); cue(2.0, 'burn', { dur: 1.1 });
        cue(2.5, 'digital', { dur: 0.7 }); cue(3.3, 'pop', { note: 'G5', gain: 0.5 });
        cue(4.4, 'pop', { note: 'E5', gain: 0.6 }); cue(4.7, 'gone');
      },
      update(t) {
        cap(t, 0.2);
        ctx.clearRect(0, 0, 1920, 1080);
        const back = tw(t, 4.4, 0.5, 'inOutSine');
        P.xf(sn, { y: 40 * (1 - tw(t, 0, 0.7, 'settle')), s: 1 - 0.04 * back, o: 1 - 0.45 * back });
        P.show(panel, t, 0.15, null, { dy: 40, blur: 6 });
        // gate → note
        const gOut = tw(t, 2.25, 0.3, 'inOutSine');
        P.xf(gate, { y: -20 * gOut, s: 1 - 0.03 * gOut, o: (t < 0.3 ? clamp(t / 0.3) : 1) * (1 - gOut) });
        P.show(note, t, 2.4, null, { dy: 30, blur: 4 });
        const rv = clamp((t - 2.5) / 0.7);
        box.textContent = rv >= 1 ? noteText : scramble(noteText, Math.floor(t * 24), Math.floor(noteText.length * rv));
        P.show(destroyed, t, 3.3, null, { dy: 10, blur: 2 });
        // pointer clicks Read and destroy
        const mv = tw(t, 0.6, 0.85, 'glide'), at = P.arc({ x: 1150, y: 1040 }, { x: ptrTo.x + ptrTo.w * 0.5, y: ptrTo.y + ptrTo.h * 0.55 }, -50, mv);
        ptr.set(at.x, at.y, clamp((t - 0.55) / 0.2) * (1 - tw(t, 2.2, 0.3)), t > 1.55 && t < 1.75 ? 1 : 0, t >= 1.65 ? t - 1.65 : -1);
        btn.style.background = t > 1.55 ? '#2b3550' : '';
        // the note leaves the server and burns there
        const pp = tw(t, 1.8, 0.5, 'inOutCubic'), pa = P.arc({ x: CARD.x + CARD.w / 2, y: CARD.y + CARD.h / 2 }, { x: 760, y: 470 }, -220, pp);
        P.xf(pk, { x: pa.x - 90, y: pa.y - 22, o: t > 1.75 && pp < 1 ? 1 : 0 });
        scipher.textContent = [0, 1, 2].map((l) => hex(Math.floor(t * 8) * 5 + l * 77, 16)).join('\n');
        P.show(scard, t, 0.3, null, { blur: 0 });
        // the slot stays, empty and dashed, after the note burns
        const burnt = tw(t, 2.0, 0.45);
        scard.firstChild.style.opacity = scipher.style.opacity = 1 - burnt;
        scard.style.background = `rgba(59,108,246,${0.12 * (1 - burnt)})`;
        scard.style.borderStyle = burnt > 0.5 ? 'dashed' : 'solid';
        const bt = (t - 2.0) / 1.2;
        if (bt > 0 && bt < 1) {
          for (let j = 0; j < 150; j++) {
            const r = P.rng(900 + j), x0 = CARD.x + r() * CARD.w, y0 = CARD.y + r() * CARD.h, d = r() * 0.35;
            const p = clamp((bt - d) / (1 - d));
            if (p <= 0 || p >= 1) continue;
            const sz = (6 + r() * 12) * (1 - p);
            const col = p < 0.35 ? `rgba(255,${Math.round(150 + 80 * r())},70,${1 - p})` : `rgba(160,150,170,${(1 - p) * 0.8})`;
            ctx.fillStyle = col;
            ctx.beginPath(); ctx.roundRect(x0 + Math.sin(p * 6 + j) * 18 * p, y0 - 160 * E.outCubic(p), sz, sz, sz * 0.25); ctx.fill();
          }
        }
        P.pop(has, t, 0.5, 2.5);
        P.pop(gone, t, 2.75);
        // second open
        P.pop(alab, t, 4.4);
        const a2 = tw(t, 4.55, 0.6, 'settle');
        P.xf(again, { y: 60 * (1 - a2), s: 0.95 + 0.05 * a2, o: clamp((t - 4.55) / 0.2) });
      },
    });
  }

  // =====================================================================================
  // 7. SITES — built-in platforms; any other site from the context menu
  // =====================================================================================
  {
    let cap, chips, row, more, bw, field, menu, smpItem, ptr, ptrA, ptrB, shield, done;
    const MAIL = new Set([6, 8, 9]);
    P.scene({
      id: 'sites', dur: 6, wipe: { dir: 1 },
      build(root, S, cue) {
        const U = S.ui;
        cap = caption(root, null, S.sites_title, null);
        row = el(root, 'div', 'sites', '', 'left:160px;top:200px;width:1600px');
        chips = S.sites.slice(0, 10).map((name, i) => {
          const e = el(row, 'div', 'site', `<div class="ic" style="background:${P.brand(i / 9)}">${P.icon(MAIL.has(i) ? 'mail' : 'chat', 24, '#fff', 2.4)}</div><span>${esc(name)}</span><div class="ok">${P.icon('check', 26, '#4ade80', 3)}</div>`);
          cue(0.45 + i * 0.09 + 0.08, 'chip', { note: ['C5', 'D5', 'E5', 'G5', 'A5', 'C6', 'D6', 'E6', 'G6', 'A6'][i] });
          return e;
        });
        if (row.offsetHeight > 200) P.fit(row, 1600, 26, 16, 200); // long translations: smaller chips, still two rows
        more = el(root, 'div', 'lead', esc(S.sites_more), 'top:452px;color:#e3e8ff;font-weight:700');
        P.fit(more, 1600, 36, 22, 50);
        bw = el(root, 'div', 'bw', `<div class="bar"><div class="dots"><i style="background:#c9cdd8"></i><i style="background:#c9cdd8"></i><i style="background:#c9cdd8"></i></div><div class="url">${P.icon('lock', 18, '#4b5266', 2.4)}${esc(S.secrets.site)}</div></div><div class="ln" style="width:42%;margin-top:30px"></div><div class="ln" style="width:70%"></div><div class="ln" style="width:56%"></div>`, 'left:360px;top:530px;width:1200px;height:420px');
        field = el(bw, 'div', 'field', esc(S.sites_field));
        shield = el(field, 'div', 'abs', P.icon('shield', 34, '#3b6cf6', 2.4), 'right:18px;top:16px');
        done = el(bw, 'div', 'chipl', `${P.icon('shield', 24, '#3b6cf6', 2.4)}${esc(S.sites_done)}`, 'right:34px;bottom:118px;color:#1d2a66;background:#e8eefd;border-color:#a9bbf5');
        const fr = P.rect(field);
        ptrA = { x: fr.x + 300, y: fr.cy };
        menu = el(root, 'div', 'menu', `<div>${esc(U.menu_back)}</div><div>${esc(U.menu_reload)}</div><hr><div class="smp"><img src="${APP_ICON}" alt="">${esc(U.menu_smp)}</div><hr><div>${esc(U.menu_inspect)}</div>`, 'transform-origin:0 100%');
        menu.style.left = ptrA.x + 8 + 'px';
        menu.style.top = ptrA.y - menu.offsetHeight - 4 + 'px';
        smpItem = menu.querySelector('.smp');
        const sr = P.rect(smpItem);
        ptrB = { x: sr.x + 160, y: sr.cy };
        ptr = P.pointer(root);
        cue(1.55, 'whoosh', { dur: 0.6 }); cue(2.9, 'click'); cue(2.95, 'pop', { note: 'G5', gain: 0.5 });
        cue(3.95, 'click'); cue(4.15, 'ping', { note: 'G6' });
      },
      update(t) {
        cap(t, 0.15);
        chips.forEach((e, i) => P.pop(e, t, 0.45 + i * 0.09));
        P.show(more, t, 1.5);
        P.show(bw, t, 1.6, null, { dy: 50, blur: 6 });
        const mv = tw(t, 2.1, 0.7, 'glide'), at = P.arc({ x: 1560, y: 1060 }, ptrA, -40, mv);
        const mv2 = tw(t, 3.25, 0.5, 'glide'), at2 = P.arc(ptrA, ptrB, -30, mv2);
        const p = t < 3.25 ? at : at2;
        const press = (t > 2.82 && t < 2.98) || (t > 3.88 && t < 4.02) ? 1 : 0;
        const since = t >= 3.95 ? t - 3.95 : t >= 2.9 ? t - 2.9 : -1;
        ptr.set(p.x, p.y, clamp((t - 2.05) / 0.2) * (1 - tw(t, 5.0, 0.4)), press, since);
        const m = tw(t, 2.95, 0.3, 'pop'), mo = tw(t, 4.05, 0.15);
        P.xf(menu, { s: 0.85 + 0.15 * m, o: clamp((t - 2.95) / 0.08) * (1 - mo) });
        smpItem.style.background = t > 3.6 ? '#e8eefd' : '';
        const g = tw(t, 4.1, 0.4);
        field.style.borderColor = g > 0 ? `rgba(59,108,246,${0.4 + 0.6 * g})` : '';
        field.style.boxShadow = g > 0 ? `0 0 0 ${5 * g}px rgba(59,108,246,.18)` : '';
        P.pop(shield, t, 4.1);
        P.pop(done, t, 4.2);
      },
    });
  }

  // =====================================================================================
  // 8. OUTRO — lock, name, promise, facts, where to get it
  // =====================================================================================
  {
    let ctx, lk, glow, name, tag, facts, url;
    const CX = 960, CY = 290, SC = 0.56;
    P.scene({
      id: 'outro', dur: 6, wipe: { x: 960, y: 540 },
      build(root, S, cue) {
        glow = el(root, 'div', 'glow', '', `left:${CX - 300}px;top:${CY - 300}px;width:600px;height:600px`);
        ctx = canvas(root);
        lk = lockSvg(root, CX, CY, SC, 'o');
        name = el(root, 'div', 'name', esc(S.reveal_name), 'top:470px');
        P.fit(name, 1600, 96, 50);
        tag = el(root, 'div', 'lead', esc(S.outro_tag), 'top:604px;font-weight:800;color:#fff');
        P.fit(tag, 1600, 52, 30, 140);
        const icons = ['shield', 'globe', 'server'];
        facts = S.outro_facts.map((f, i) => el(root, 'div', 'fact', `${P.icon(icons[i] || 'check', 26, '#9fb2ff', 2.4)}${esc(f)}`, 'top:716px'));
        const gap = 20, width = () => facts.reduce((s, f) => s + f.offsetWidth, 0) + gap * (facts.length - 1);
        for (let px = 24; width() > 1600 && px >= 16; px--) facts.forEach((f) => { f.style.fontSize = px + 'px'; });
        const total = width();
        let x = 960 - total / 2;
        facts.forEach((f) => { f.style.left = x + 'px'; x += f.offsetWidth + gap; });
        url = el(root, 'div', 'url', esc(S.outro_url), 'top:842px');
        cue(1.25, 'lock'); cue(1.3, 'chime', { notes: ['E5', 'G5', 'C6', 'E6'] });
        facts.forEach((_, i) => cue(2.3 + i * 0.12, 'pop', { note: ['G5', 'C6', 'E6'][i], gain: 0.45 }));
      },
      update(t) {
        ctx.clearRect(0, 0, 1920, 1080);
        const solid = tw(t, 0.95, 0.3, 'inOutSine'), click = tw(t, 1.25, 0.12, 'inCubic');
        const lift = -26 * (1 - click), bob = Math.sin((t - 1.5) * 1.6) * 5 * tw(t, 1.5, 0.8, 'inOutSine');
        drawLock(ctx, t, { cx: CX, cy: CY, sc: SC, t0: -0.1, lift, solid, bob, seed: 77 });
        const squash = t > 1.37 ? Math.exp(-(t - 1.37) * 9) * Math.sin((t - 1.37) * 30) : 0;
        P.xf(lk.box, { y: bob, o: solid, sx: 1 + 0.03 * squash, sy: 1 - 0.04 * squash });
        lk.shk.setAttribute('transform', `translate(0 ${lift.toFixed(2)})`);
        P.xf(glow, { s: 0.85 + 0.15 * solid + 0.05 * Math.sin(t * 2.4), o: 0.2 + 0.6 * solid });
        P.show(name, t, 1.4, null, { s: 0.95, blur: 14 });
        P.show(tag, t, 1.8);
        facts.forEach((f, i) => P.pop(f, t, 2.3 + i * 0.12));
        P.show(url, t, 2.8);
      },
    });
  }
})();
