/* Blackhat & Co. — motion system: Lenis + GSAP (ScrollTrigger, SplitText, MorphSVG, ScrambleText, DrawSVG) */
(() => {
  'use strict';

  // ---- edit this before launch ----
  const CONTACT_EMAIL = 'contact@blackhatandco.com';

  const root = document.documentElement;
  const $ = (s, c = document) => c.querySelector(s);
  const $$ = (s, c = document) => Array.from(c.querySelectorAll(s));
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const finePointer = window.matchMedia('(hover:hover) and (pointer:fine)').matches;

  $$('[data-email]').forEach(a => { a.textContent = CONTACT_EMAIL; a.href = 'mailto:' + CONTACT_EMAIL; });

  // UTC clock
  const clock = $('#clock');
  const tick = () => { if (clock) clock.textContent = new Date().toISOString().slice(11, 19) + ' UTC'; };
  tick(); setInterval(tick, 1000);

  // ---- contact form (mailto, no backend) ----
  const form = $('#contactForm');
  if (form) {
    const status = $('#formStatus');
    form.addEventListener('submit', e => {
      e.preventDefault();
      const d = Object.fromEntries(new FormData(form).entries());
      const emailOk = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(d.email || '');
      const bad = [];
      if (!d.name || !d.name.trim()) bad.push('name');
      if (!emailOk) bad.push('email');
      if (!d.message || !d.message.trim()) bad.push('message');
      $$('.field', form).forEach(f => f.classList.remove('is-bad'));
      if (bad.length) {
        bad.forEach(n => { const el = form.elements[n]; if (el) el.closest('.field').classList.add('is-bad'); });
        status.textContent = 'Please complete: ' + bad.join(', ') + '.';
        return;
      }
      const body = `Name: ${d.name}\nEmail: ${d.email}\nOrganization: ${d.org || '-'}\nEngagement: ${d.type}\n\n${d.message}`;
      status.textContent = 'Opening your mail app. Nothing is sent until you press send there. If nothing opens, email ' + CONTACT_EMAIL + '.';
      window.location.href = `mailto:${CONTACT_EMAIL}?subject=${encodeURIComponent('Blackhat & Co. engagement: ' + d.type)}&body=${encodeURIComponent(body)}`;
    });
  }

  // ---- static fallback ----
  const libsOk = window.gsap && window.ScrollTrigger && window.SplitText && window.MorphSVGPlugin;
  if (!libsOk || reduce) {
    root.classList.remove('js');
    root.classList.add('no-motion');
    window.__bhReady = true;
    return;
  }
  window.__bhReady = true;

  gsap.registerPlugin(ScrollTrigger, ScrambleTextPlugin, DrawSVGPlugin, SplitText, MorphSVGPlugin);
  gsap.defaults({ ease: 'power3.out' });
  if ('scrollRestoration' in history) history.scrollRestoration = 'manual';
  window.scrollTo(0, 0);

  /* ================= LENIS ================= */
  let lenis = null;
  if (window.Lenis) {
    lenis = new Lenis({ lerp: 0.085, smoothWheel: true, wheelMultiplier: 1 });
    window.__lenis = lenis;
    lenis.on('scroll', ScrollTrigger.update);
    gsap.ticker.add(time => lenis.raf(time * 1000));
    gsap.ticker.lagSmoothing(0);
    lenis.stop();
  }
  $$('a[href^="#"]').forEach(a => a.addEventListener('click', e => {
    const id = a.getAttribute('href');
    const target = id === '#top' ? 0 : $(id);
    if (target === null) return;
    e.preventDefault();
    if (lenis) lenis.scrollTo(target, { duration: 1.6, easing: t => 1 - Math.pow(1 - t, 4) });
    else if (target === 0) window.scrollTo({ top: 0, behavior: 'smooth' });
    else target.scrollIntoView({ behavior: 'smooth' });
  }));

  // hand a finished heading to the WebGL chromatic-warp layer (js/fx.js)
  const warp = (el, opts) => { if (!el) return; (window.__bhWarpQueue = window.__bhWarpQueue || []).push({ el, opts }); };

  // everything that measures text runs after fonts are ready
  function boot() {
  /* ================= SPLITS + START STATES ================= */
  const heroSplit = SplitText.create('.hero__title .line__in', { type: 'chars', charsClass: 'char' });
  const sceneSplits = $$('.scene').map(sc => SplitText.create($$('.scene__title .line__in', sc), { type: 'chars', charsClass: 'char' }));
  gsap.set('.line__in', { visibility: 'visible' });
  gsap.set('.reveal-lines .line__in', { yPercent: 112 });
  gsap.set(heroSplit.chars, { yPercent: 118, rotate: 6, transformOrigin: '0% 100%' });
  sceneSplits.forEach(s => gsap.set(s.chars, { yPercent: 118, rotate: 5, transformOrigin: '0% 100%' }));

  /* ================= PRELOADER (MorphSVG) ================= */
  const ICON = {
    lock: 'M30 44V32C30 20 39 12 50 12C61 12 70 20 70 32V44H78V88H22V44Z',
    eye: 'M6 52C20 30 38 22 50 22C62 22 80 30 94 52C80 70 62 78 50 78C38 78 20 70 6 52Z',
    hat: 'M6 64C6 58 22 56 29 56C28 36 38 24 50 26C62 24 72 36 71 56C78 56 94 58 94 64C94 70 72 72 50 72C28 72 6 70 6 64Z'
  };
  const loaderNum = $('#loaderNum'), loaderLabel = $('#loaderLabel');
  const count = { v: 0 };
  const pre = gsap.timeline({ paused: true });
  pre
    .from('#loaderPath', { drawSVG: '0%', duration: .8, ease: 'power2.inOut' }, 0)
    .to(count, { v: 100, duration: 2.1, ease: 'power2.inOut', onUpdate: () => { loaderNum.textContent = String(Math.round(count.v)).padStart(3, '0'); } }, 0)
    .to('.loader__bar i', { scaleX: 1, duration: 2.1, ease: 'power2.inOut' }, 0)
    .to('#lockDetails', { opacity: 0, duration: .2 }, .7)
    .to('#loaderPath', { morphSVG: ICON.eye, duration: .6, ease: 'expo.inOut' }, .75)
    .to('#eyeDetails', { opacity: 1, duration: .25 }, 1.1)
    .to('#eyeDetails', { x: -6, duration: .18, ease: 'power2.inOut' }, 1.2)
    .to('#eyeDetails', { x: 6, duration: .26, ease: 'power2.inOut' }, 1.38)
    .to('#eyeDetails', { x: 0, duration: .16, ease: 'power2.inOut' }, 1.64)
    .add(() => gsap.to(loaderLabel, { duration: .5, scrambleText: { text: 'VERIFYING SOURCES', chars: '01<>/#', speed: .7 } }), .75)
    .to('#loaderG', { scaleY: .08, svgOrigin: '50 50', duration: .07, yoyo: true, repeat: 1, ease: 'power1.in' }, 1.5)
    .to('#eyeDetails', { opacity: 0, duration: .15 }, 1.6)
    .to('#loaderPath', { morphSVG: ICON.hat, duration: .6, ease: 'expo.inOut' }, 1.65)
    .to('#hatDetails', { opacity: 1, duration: .2 }, 2.05)
    .add(() => gsap.to(loaderLabel, { duration: .5, scrambleText: { text: 'ACCESS GRANTED', chars: '01<>/#', speed: .7 } }), 1.65)
    .to('.loader__inner', { y: -30, opacity: 0, duration: .5, ease: 'power3.in' }, 2.45)
    .to('.loader__panel--top', { yPercent: -100, duration: 1, ease: 'expo.inOut' }, 2.75)
    .to('.loader__panel--bot', { yPercent: 100, duration: 1, ease: 'expo.inOut' }, 2.75)
    .add(() => { window.dispatchEvent(new Event('bh:intro')); heroIntro.play(); }, 2.9)
    .add(() => { $('.loader').style.display = 'none'; if (lenis) lenis.start(); ScrollTrigger.refresh(); }, 3.75);

  /* ================= HERO ================= */
  const heroIntro = gsap.timeline({ paused: true });
  heroIntro
    .to('.hero__kicker', { opacity: 1, duration: .6 }, 0)
    .to(heroSplit.chars, { yPercent: 0, rotate: 0, duration: 1.2, stagger: .028, ease: 'expo.out' }, .05)
    .to('.redact .bar', { scaleX: 0, transformOrigin: 'right center', duration: .9, ease: 'expo.inOut' }, .75)
    .fromTo('.hero__sub', { y: 20 }, { opacity: .82, y: 0, duration: .9 }, .7)
    .fromTo('.hero__cta', { y: 20 }, { opacity: 1, y: 0, duration: .9 }, .8)
    .to('.hud,.hero__scroll,.hero__hint', { opacity: 1, duration: .8, stagger: .08 }, .9)
    .add(() => $$('.hero__title .line').forEach(warp));

  const hero = $('.hero');
  gsap.to('.hero__title .line:nth-child(1)', { yPercent: -40, ease: 'none', scrollTrigger: { trigger: hero, start: 'top top', end: 'bottom top', scrub: true } });
  gsap.to('.hero__title .line:nth-child(2)', { yPercent: -90, ease: 'none', scrollTrigger: { trigger: hero, start: 'top top', end: 'bottom top', scrub: true } });
  gsap.to('.hero__inner', { opacity: 0, ease: 'power1.in', scrollTrigger: { trigger: hero, start: '35% top', end: 'bottom top', scrub: true } });

  // pointer coordinates HUD
  const coords = $('#coords');
  window.addEventListener('pointermove', e => {
    if (coords) coords.textContent = `X ${String(Math.round(e.clientX)).padStart(4, '0')} / Y ${String(Math.round(e.clientY)).padStart(4, '0')}`;
  }, { passive: true });

  /* ================= NAV THEME ================= */
  const nav = $('.nav');
  const setTheme = t => { if (nav.dataset.theme !== t) nav.dataset.theme = t; };
  $$('main [data-theme], footer[data-theme]').forEach(el => {
    if (el.classList.contains('scene') || el.classList.contains('reel')) return;
    ScrollTrigger.create({ trigger: el, start: 'top 36px', end: 'bottom 36px', onToggle: self => { if (self.isActive) setTheme(el.dataset.theme); } });
  });

  // nav hover scramble
  $$('[data-hover-scramble]').forEach(a => {
    const text = a.textContent;
    a.addEventListener('mouseenter', () => gsap.to(a, { duration: .55, scrambleText: { text, chars: '01<>/#█', speed: .9 }, overwrite: true }));
  });

  /* ================= PROGRESS + HUD ================= */
  const prog = $('.progress i'), pct = $('#scrollpct');
  ScrollTrigger.create({
    start: 0, end: 'max',
    onUpdate: self => {
      gsap.set(prog, { scaleX: self.progress });
      if (pct) pct.textContent = 'SCROLL ' + String(Math.round(self.progress * 100)).padStart(3, '0') + '%';
    }
  });

  /* ================= MARQUEE ================= */
  const mq = gsap.to('.marquee__track', { xPercent: -50, ease: 'none', duration: 40, repeat: -1 });
  ScrollTrigger.create({
    onUpdate: self => {
      const boost = 1 + Math.min(Math.abs(self.getVelocity()) / 220, 7);
      gsap.to(mq, { timeScale: self.direction * boost, duration: .25, overwrite: true });
    }
  });
  ScrollTrigger.addEventListener('scrollEnd', () => gsap.to(mq, { timeScale: 1, duration: .9, overwrite: true }));

  /* ================= REEL ================= */
  const reel = $('.reel'), stage = $('.reel__stage'), scenes = $$('.scene');
  const themes = ['dark', 'light', 'dark', 'red'];
  const reelNum = $('#reelNum'), reelBar = $('.reel__bar i');

  gsap.to(sceneSplits[0].chars, {
    yPercent: 0, rotate: 0, duration: 1.1, stagger: .03, ease: 'expo.out',
    scrollTrigger: { trigger: reel, start: 'top 65%', once: true },
    onComplete: () => warp($('.scene__title', scenes[0]))
  });
  // scenes 2-4 reveal on a scrubbed timeline, so their chromatic-warp copies switch on
  // only while the last character has fully landed (and off again if you scroll back)
  [1, 2, 3].forEach(i => {
    const chars = sceneSplits[i].chars, last = chars[chars.length - 1];
    warp($('.scene__title', scenes[i]), { gate: () => Math.abs(gsap.getProperty(last, 'yPercent')) < 0.5 && Math.abs(gsap.getProperty(last, 'rotate')) < 0.2 });
  });

  const rt = gsap.timeline({ defaults: { ease: 'none' } });
  [1, 2, 3].forEach((i, n) => {
    const t = 1 + n, sc = scenes[i];
    rt.to($('.scene__title', scenes[i - 1]), { scale: .86, opacity: .2, transformOrigin: '50% 50%', duration: .7 }, t)
      .to(sc, { clipPath: 'inset(0% 0% 0% 0%)', duration: .7, ease: 'power2.inOut' }, t)
      .to(sceneSplits[i].chars, { yPercent: 0, rotate: 0, duration: .55, stagger: .018, ease: 'expo.out' }, t + .3);
  });
  rt.to({}, { duration: .5 }, 3.7);

  let lastIdx = -1;
  const syncReel = self => {
    const time = rt.time();
    const idx = time >= 3.3 ? 3 : time >= 2.3 ? 2 : time >= 1.3 ? 1 : 0;
    if (idx !== lastIdx) { lastIdx = idx; reelNum.textContent = String(idx + 1).padStart(2, '0'); }
    setTheme(themes[idx]);
    gsap.set(reelBar, { scaleX: self.progress });
  };
  ScrollTrigger.create({
    trigger: reel, start: 'top top', end: '+=420%', pin: stage, scrub: .6, animation: rt,
    onUpdate: syncReel, onToggle: self => { if (self.isActive) syncReel(self); }
  });

  /* ================= HEADINGS ================= */
  $$('.reveal-lines').forEach(el => {
    gsap.to($$('.line__in', el), {
      yPercent: 0, duration: 1.2, stagger: .1, ease: 'expo.out',
      scrollTrigger: { trigger: el, start: 'top 82%', once: true },
      onComplete: () => warp(el)
    });
  });
  $$('[data-scramble]').forEach(el => {
    const final = el.dataset.scramble;
    ScrollTrigger.create({ trigger: el, start: 'top 90%', once: true,
      onEnter: () => gsap.to(el, { duration: 1.1, scrambleText: { text: final, chars: '01█▓░<>/', speed: .6 } }) });
  });

  /* ================= SERVICES (horizontal) ================= */
  gsap.from('.services__head > *', { y: 36, opacity: 0, duration: .9, stagger: .1,
    scrollTrigger: { trigger: '.services', start: 'top 75%', once: true },
    onComplete: () => warp($('#servicesTitle')) });

  const mm = gsap.matchMedia();
  mm.add('(min-width: 801px)', () => {
    const track = $('.track'), bar = $('.services__progress i'), svcCount = $('#svcCount');
    const dist = () => Math.max(0, track.scrollWidth - window.innerWidth);
    const skewTo = gsap.quickTo(track, 'skewX', { duration: .5, ease: 'power3' });
    gsap.to(track, {
      x: () => -dist(), ease: 'none',
      scrollTrigger: {
        trigger: '.services', start: 'top top', end: () => '+=' + (dist() * 1.15),
        pin: '.services__pin', scrub: .8, invalidateOnRefresh: true, anticipatePin: 1,
        onUpdate: self => {
          gsap.set(bar, { scaleX: self.progress });
          svcCount.textContent = String(Math.min(10, Math.round(self.progress * 9) + 1)).padStart(2, '0');
          skewTo(gsap.utils.clamp(-6, 6, self.getVelocity() / -450));
        },
        onScrubComplete: () => skewTo(0)
      }
    });
    gsap.from('.card', { y: 80, opacity: 0, rotateY: -18, duration: 1, stagger: .07, ease: 'expo.out',
      scrollTrigger: { trigger: '.services', start: 'top 70%', once: true } });
  });
  mm.add('(max-width: 800px)', () => {
    $$('.card').forEach(c => gsap.from(c, { y: 50, opacity: 0, duration: .8, scrollTrigger: { trigger: c, start: 'top 88%', once: true } }));
  });

  // 3D tilt + glow on cards
  if (finePointer) {
    $$('.card').forEach(card => {
      const rx = gsap.quickTo(card, 'rotationX', { duration: .6, ease: 'power3' });
      const ry = gsap.quickTo(card, 'rotationY', { duration: .6, ease: 'power3' });
      gsap.set(card, { transformPerspective: 900 });
      card.addEventListener('pointermove', e => {
        const r = card.getBoundingClientRect();
        const px = (e.clientX - r.left) / r.width, py = (e.clientY - r.top) / r.height;
        ry((px - .5) * 16); rx(-(py - .5) * 16);
        card.style.setProperty('--gx', (px * 100) + '%'); card.style.setProperty('--gy', (py * 100) + '%');
      });
      card.addEventListener('pointerleave', () => { rx(0); ry(0); });
    });
  }

  /* ================= COMPETITIVE ================= */
  gsap.timeline({ scrollTrigger: { trigger: '.comp__cols', start: 'top 78%', once: true } })
    .from('.col__title', { opacity: 0, y: 20, duration: .6, stagger: .1 })
    .from('.list--do li', { opacity: 0, x: -30, duration: .7, stagger: .07, ease: 'expo.out' }, '<.1')
    .from('.list--dont li', { opacity: 0, x: 30, duration: .7, stagger: .07, ease: 'expo.out' }, '<')
    .to('.list--dont li i', { scaleX: 1, duration: .55, stagger: .12, ease: 'expo.inOut' }, '+=.1');

  /* ================= CASE FILE ================= */
  if ($('.dossier')) {
  gsap.from('.dossier', { y: 80, opacity: 0, rotateX: 8, transformPerspective: 1200, duration: 1.1, ease: 'expo.out',
    scrollTrigger: { trigger: '.dossier', start: 'top 85%', once: true } });
  gsap.from('.stamp', { scale: 2.6, opacity: 0, duration: .4, stagger: .2, ease: 'power4.in',
    scrollTrigger: { trigger: '.dossier', start: 'top 55%', once: true } });
  $$('.findings li').forEach(li => {
    gsap.to($('.bar', li), { scaleX: 0, transformOrigin: 'right center', ease: 'none',
      scrollTrigger: { trigger: li, start: 'top 88%', end: 'top 55%', scrub: true } });
  });
  gsap.from('.dossier__out', { y: 30, opacity: 0, duration: .7, scrollTrigger: { trigger: '.dossier__out', start: 'top 92%', once: true } });
  }

  /* ================= PROCESS (MorphSVG emblem) ================= */
  const STEP_ICONS = [
    ['SCOPE', 'M45 10H55V45H90V55H55V90H45V55H10V45H45Z'],
    ['COLLECT', 'M60.5 65.6A30 30 0 1 1 65.6 60.5L88 83L83 88Z'],
    ['VERIFY', 'M14 52L26 40L42 56L76 22L88 34L42 80Z'],
    ['REPORT', 'M24 10H62L80 28V90H24Z'],
    ['ACT', 'M50 8L84 20V48C84 70 68 84 50 92C32 84 16 70 16 48V20Z']
  ];
  const emblemLabel = $('#emblemLabel');
  let emblemIdx = 0;
  const morphTo = i => {
    if (i === emblemIdx || i < 0) return;
    emblemIdx = i;
    gsap.to('#emblemPath', { morphSVG: STEP_ICONS[i][1], duration: .8, ease: 'expo.inOut', overwrite: true });
    gsap.fromTo('.emblem svg', { rotate: i % 2 ? -12 : 12, scale: .85 }, { rotate: 0, scale: 1, duration: .9, ease: 'expo.out', overwrite: true });
    gsap.to(emblemLabel, { duration: .6, scrambleText: { text: `0${i + 1} / ${STEP_ICONS[i][0]}`, chars: '01<>/', speed: .8 }, overwrite: true });
  };
  gsap.to('.steps__line i', { scaleY: 1, ease: 'none', scrollTrigger: { trigger: '.steps', start: 'top 60%', end: 'bottom 70%', scrub: true } });
  $$('.step').forEach((step, i) => {
    ScrollTrigger.create({
      trigger: step, start: 'top 62%',
      onEnter: () => { step.classList.add('is-on'); morphTo(i); },
      onLeaveBack: () => { step.classList.remove('is-on'); morphTo(Math.max(0, i - 1)); if (i === 0) { emblemIdx = -1; morphTo(0); } }
    });
  });

  /* ================= CONTACT ================= */
  gsap.from('.form > *', { y: 30, opacity: 0, duration: .8, stagger: .06, ease: 'expo.out',
    scrollTrigger: { trigger: '.form', start: 'top 82%', once: true } });
  gsap.from('.contact__list li', { x: -30, opacity: 0, duration: .8, stagger: .1, ease: 'expo.out',
    scrollTrigger: { trigger: '.contact__list', start: 'top 88%', once: true } });

  /* ================= FOOTER WORDMARK ================= */
  gsap.from('.footer__mark > span', { yPercent: 105, duration: 1.3, stagger: .1, ease: 'expo.out',
    scrollTrigger: { trigger: '.footer', start: 'top 85%', once: true },
    onComplete: () => warp($('.footer__mark')) });

  /* ================= MAGNETIC BUTTONS ================= */
  if (finePointer) {
    $$('.magnetic').forEach(btn => {
      const inner = btn.querySelector('span');
      const bx = gsap.quickTo(btn, 'x', { duration: .5, ease: 'power3' }), by = gsap.quickTo(btn, 'y', { duration: .5, ease: 'power3' });
      const ix = inner && gsap.quickTo(inner, 'x', { duration: .5, ease: 'power3' }), iy = inner && gsap.quickTo(inner, 'y', { duration: .5, ease: 'power3' });
      btn.addEventListener('pointermove', e => {
        const r = btn.getBoundingClientRect();
        const dx = e.clientX - (r.left + r.width / 2), dy = e.clientY - (r.top + r.height / 2);
        bx(dx * .32); by(dy * .45); if (ix) { ix(dx * .14); iy(dy * .2); }
      });
      btn.addEventListener('pointerleave', () => {
        gsap.to(btn, { x: 0, y: 0, duration: 1, ease: 'elastic.out(1, .35)', overwrite: true });
        if (inner) gsap.to(inner, { x: 0, y: 0, duration: 1, ease: 'elastic.out(1, .35)', overwrite: true });
      });
    });
  }

  /* ================= CURSOR ================= */
  if (finePointer) {
    const cur = $('.cursor'), label = $('.cursor__label');
    root.classList.add('cursor-on');
    const qx = gsap.quickTo(cur, 'x', { duration: .22, ease: 'power3' }), qy = gsap.quickTo(cur, 'y', { duration: .22, ease: 'power3' });
    window.addEventListener('pointermove', e => { cur.classList.add('is-on'); qx(e.clientX); qy(e.clientY); }, { passive: true });
    document.addEventListener('mouseover', e => {
      const t = e.target;
      const interactive = t.closest('a,button,input,select,textarea,.card');
      const inHero = !interactive && t.closest('.hero');
      cur.classList.toggle('is-big', !!interactive);
      cur.classList.toggle('is-label', !!inHero);
      label.textContent = inHero ? 'HOLD' : '';
    });
    document.addEventListener('mouseleave', () => cur.classList.remove('is-on'));
    document.addEventListener('pointerdown', () => { if (cur.classList.contains('is-label')) label.textContent = 'SCAN'; });
    document.addEventListener('pointerup', () => { if (cur.classList.contains('is-label')) label.textContent = 'HOLD'; });
  }

  ScrollTrigger.refresh();
  pre.play();
  } // end boot

  /* ================= GO ================= */
  const fontsReady = document.fonts && document.fonts.load
    ? Promise.race([
        Promise.all([document.fonts.load('700 1em "Space Grotesk"'), document.fonts.load('400 1em "JetBrains Mono"')]).then(() => document.fonts.ready),
        new Promise(r => setTimeout(r, 2000))
      ]).catch(() => {})
    : Promise.resolve();
  fontsReady.then(boot);
  window.addEventListener('load', () => ScrollTrigger.refresh());
})();
