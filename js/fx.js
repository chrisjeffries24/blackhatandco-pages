/* Blackhat & Co. — FX layer
   1) Chromatic warp: big headings are redrawn into WebGL textures (glyph positions read
      straight from the DOM) and bend with an RGB split around the cursor, scaled by mouse
      speed. Scrolling adds a vertical chromatic smear.
   2) Magnifying lens: an SVG-filter backdrop lens with per-channel refraction follows the
      cursor over reading-heavy sections ([data-lens]). */
import * as THREE from '../vendor/three.module.min.js';

(function init() {
  const root = document.documentElement;
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const touch = window.matchMedia('(hover: none), (pointer: coarse)').matches;
  const canvas = document.getElementById('fx');
  if (!canvas || reduce || touch || root.classList.contains('no-motion')) { if (canvas) canvas.style.display = 'none'; return; }

  /* ================= LENS ================= */
  const LENS = 190;
  const lens = document.querySelector('.lens');
  const handle = document.querySelector('.lens-handle');
  (function buildLensMap() {
    const c = document.createElement('canvas'); c.width = c.height = LENS;
    const ctx = c.getContext('2d'); const img = ctx.createImageData(LENS, LENS);
    const R = LENS / 2, S = 133, M = 1.6; // S must match the red-channel feDisplacementMap scale
    const ss = (a, b, x) => { const t = Math.min(1, Math.max(0, (x - a) / (b - a))); return t * t * (3 - 2 * t); };
    for (let y = 0; y < LENS; y++) for (let x = 0; x < LENS; x++) {
      const dx = (x + 0.5 - R) / R, dy = (y + 0.5 - R) / R, r = Math.hypot(dx, dy);
      let ox = 0, oy = 0;
      if (r < 1) {
        const edge = ss(0.72, 1.0, r);
        const f = (1 / M) * (1 - edge) + edge;                       // magnify centre, relax at the rim
        const rim = Math.sin(Math.min(1, Math.max(0, (r - 0.78) / 0.22)) * Math.PI) * 0.2; // glass rim bend
        const k = (f - 1) - rim;
        ox = dx * R * k; oy = dy * R * k;
      }
      const i = (y * LENS + x) * 4;
      img.data[i] = Math.max(0, Math.min(255, Math.round(127.5 + (ox / S) * 255)));
      img.data[i + 1] = Math.max(0, Math.min(255, Math.round(127.5 + (oy / S) * 255)));
      img.data[i + 2] = 128; img.data[i + 3] = 255;
    }
    ctx.putImageData(img, 0, 0);
    const map = document.getElementById('lensMap');
    if (map) { map.setAttribute('href', c.toDataURL()); map.setAttribute('width', LENS); map.setAttribute('height', LENS); }
  })();

  const L = { x: innerWidth / 2, y: innerHeight / 2, tx: innerWidth / 2, ty: innerHeight / 2, show: 0, target: 0 };

  /* ================= WARP TEXT ================= */
  let renderer;
  try { renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true, premultipliedAlpha: true }); }
  catch (e) { canvas.style.display = 'none'; return; }
  const DPR = Math.min(window.devicePixelRatio || 1, 2);
  renderer.setPixelRatio(DPR);
  renderer.setSize(innerWidth, innerHeight, false);
  renderer.setClearColor(0x000000, 0);

  const scene = new THREE.Scene();
  const cam = new THREE.OrthographicCamera(0, innerWidth, 0, -innerHeight, -10, 10);
  const geo = new THREE.PlaneGeometry(1, 1);
  const BG = { dark: new THREE.Vector3(0.039, 0.039, 0.039), light: new THREE.Vector3(0.957, 0.957, 0.945) };

  // tuning (px)
  const shared = {
    uMouse: { value: new THREE.Vector2(-9999, -9999) }, uVelo: { value: 0 }, uTime: { value: 0 },
    uWarp: { value: 22 }, uCA: { value: 8 }, uRadius: { value: 300 }, uNoise: { value: 2.5 }, uScroll: { value: 0 }
  };

  const vert = 'varying vec2 vUv; void main(){ vUv = uv; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }';
  const frag = /* glsl */`
    uniform sampler2D tMap; uniform vec4 uRect; uniform vec2 uMouse; uniform vec3 uBg;
    uniform float uVelo, uTime, uWarp, uCA, uRadius, uNoise, uScroll, uAlpha;
    uniform vec2 uClip;   // visible screen band (px) — follows the reel's clip-path wipes
    varying vec2 vUv;
    void main(){
      vec2 p = vec2(uRect.x + vUv.x * uRect.z, uRect.y + (1.0 - vUv.y) * uRect.w);   // screen px, y down
      if (p.y < uClip.x || p.y > uClip.y) { gl_FragColor = vec4(0.0); return; }
      vec2 dir = p - uMouse; float dist = length(dir);
      vec2 nd = dist > 0.0 ? dir / dist : vec2(0.0);
      float s = smoothstep(uRadius * (1.0 + uVelo * 0.25), 0.0, dist);
      float t = uTime * 3.0;
      vec2 wob = vec2(sin(p.y * 0.035 + t) * cos(p.x * 0.035 - t), cos(p.y * 0.035 + t) * sin(p.x * 0.035 - t)) * uNoise * s * (uVelo + 0.25);
      vec2 offPx = -nd * s * uVelo * uWarp + wob;
      vec2 caPx = nd * s * uVelo * uCA + vec2(0.0, uScroll);
      vec2 toUv = vec2(1.0 / uRect.z, -1.0 / uRect.w);
      vec2 uv = vUv + offPx * toUv;
      vec4 sr = texture2D(tMap, uv + caPx * toUv);
      vec4 sg = texture2D(tMap, uv);
      vec4 sb = texture2D(tMap, uv - caPx * toUv);
      vec3 a = vec3(sr.a, sg.a, sb.a) * uAlpha;
      vec3 ink = vec3(sr.r, sg.g, sb.b);
      float A = max(max(a.r, a.g), a.b);
      vec3 outc = mix(uBg, ink, a);
      gl_FragColor = vec4(outc - uBg * (1.0 - A), A);   // premultiplied: exact per-channel mix over the section colour
    }`;

  BG.red = new THREE.Vector3(0.898, 0.086, 0.11);
  const items = [];
  const themeOf = el => {
    const s = el.closest('.scene[data-theme], section[data-theme], footer[data-theme], .marquee');
    const t = s && s.dataset.theme;
    return t === 'light' ? 'light' : t === 'red' ? 'red' : 'dark';
  };
  const scenes = Array.from(document.querySelectorAll('.scene'));
  const insetTop = sc => { const m = /inset\(\s*([\d.]+)%/.exec(sc.style.clipPath || ''); return m ? parseFloat(m[1]) / 100 : (sc === scenes[0] ? 0 : 1); };

  function capture(el) {
    el.classList.add('warp-measure');             // measure glyphs without reveal/scale transforms
    const r = el.getBoundingClientRect();
    const fs = parseFloat(getComputedStyle(el).fontSize) || 32;
    const pad = Math.ceil(fs * 0.4);
    const W = Math.ceil(r.width + pad * 2), H = Math.ceil(r.height + pad * 2);
    const c = document.createElement('canvas');
    c.width = Math.max(2, Math.ceil(W * DPR)); c.height = Math.max(2, Math.ceil(H * DPR));
    const ctx = c.getContext('2d');
    ctx.scale(DPR, DPR);
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    const range = document.createRange();
    let n;
    while ((n = walker.nextNode())) {
      const txt = n.nodeValue;
      if (!txt || !txt.trim()) continue;
      const cs = getComputedStyle(n.parentElement);
      ctx.font = `${cs.fontStyle} ${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`;
      ctx.fillStyle = cs.color;
      ctx.textBaseline = 'alphabetic';
      const m = ctx.measureText('Hg');
      const asc = m.fontBoundingBoxAscent || parseFloat(cs.fontSize) * 0.86;
      for (let i = 0; i < txt.length; i++) {
        const ch = txt[i];
        if (ch === ' ' || ch === '\n' || ch === '\t' || ch === ' ') continue;
        range.setStart(n, i); range.setEnd(n, i + 1);
        const rr = range.getBoundingClientRect();
        if (!rr.width) continue;
        ctx.fillText(ch, rr.left - r.left + pad, rr.top - r.top + pad + asc);
      }
    }
    el.classList.remove('warp-measure');
    return { c, pad, w: r.width, h: r.height };
  }

  function build(it) {
    it.el.classList.remove('warp-on');            // read real colours
    const { c, pad, w, h } = capture(it.el);
    it.pad = pad; it.baseW = w; it.baseH = h;
    const tex = new THREE.CanvasTexture(c);
    tex.minFilter = THREE.LinearFilter; tex.magFilter = THREE.LinearFilter; tex.generateMipmaps = false;
    if (it.tex) it.tex.dispose();
    it.tex = tex;
    if (!it.mesh) {
      it.mat = new THREE.ShaderMaterial({
        vertexShader: vert, fragmentShader: frag, transparent: true, depthTest: false, depthWrite: false,
        blending: THREE.CustomBlending, blendEquation: THREE.AddEquation,
        blendSrc: THREE.OneFactor, blendDst: THREE.OneMinusSrcAlphaFactor,
        blendSrcAlpha: THREE.OneFactor, blendDstAlpha: THREE.OneMinusSrcAlphaFactor,
        uniforms: { ...shared, tMap: { value: tex }, uRect: { value: new THREE.Vector4() }, uBg: { value: BG[it.theme] }, uAlpha: { value: 1 },
                    uClip: { value: new THREE.Vector2(-1e6, 1e6) } }
      });
      it.mesh = new THREE.Mesh(geo, it.mat);
      it.mesh.frustumCulled = false;
      scene.add(it.mesh);
    } else {
      it.mat.uniforms.tMap.value = tex;
    }
    if (it.open) it.el.classList.add('warp-on');
  }

  // opts.gate(): GL copy only shows (and DOM text hides) while this returns true,
  // e.g. once a scrubbed character reveal has fully landed
  function register(el, opts) {
    if (!el || items.some(i => i.el === el)) return;
    const sc = el.closest('.scene');
    const it = { el, theme: themeOf(el), fade: el.closest('[data-warp-fade]'), gate: opts && opts.gate, open: !(opts && opts.gate),
                 scene: sc, sceneIdx: sc ? scenes.indexOf(sc) : -1 };
    items.push(it);
    build(it);
  }
  const take = x => x && (x.el ? register(x.el, x.opts) : register(x));
  (window.__bhWarpQueue || []).forEach(take);
  window.__bhWarpQueue = { push: take };          // later calls from main.js register directly
  window.addEventListener('bh:warp', e => take(e.detail));

  /* ================= POINTER ================= */
  const P = { x: -9999, y: -9999, lx: 0, ly: 0, tv: 0, v: 0, has: false };
  window.addEventListener('pointermove', e => {
    if (P.has) {
      const d = Math.hypot(e.clientX - P.lx, e.clientY - P.ly) / innerHeight;
      P.tv = Math.min(Math.max(P.tv, d * 70), 1.4);
    }
    P.has = true; P.x = e.clientX; P.y = e.clientY; P.lx = e.clientX; P.ly = e.clientY;
    L.tx = e.clientX; L.ty = e.clientY;
    lensTarget(e.target);
  }, { passive: true });
  function lensTarget(t) {
    const zone = t && t.closest && t.closest('[data-lens]');
    // headings already warp; keep the lens for body text so the two effects don't stack
    const blocked = t && t.closest && t.closest('a,button,input,select,textarea,label,.card,.warp-on');
    L.target = zone && !blocked ? 1 : 0;
  }
  // scrolling moves content under a still pointer: re-check what the lens is over
  window.addEventListener('scroll', () => { if (P.has) lensTarget(document.elementFromPoint(P.x, P.y)); }, { passive: true });
  document.addEventListener('mouseleave', () => { L.target = 0; P.x = P.y = -9999; });

  /* ================= RESIZE ================= */
  let rt = 0;
  window.addEventListener('resize', () => {
    renderer.setSize(innerWidth, innerHeight, false);
    cam.right = innerWidth; cam.bottom = -innerHeight; cam.updateProjectionMatrix();
    clearTimeout(rt);
    rt = setTimeout(() => items.forEach(build), 250);
  });
  if (document.fonts) document.fonts.addEventListener && document.fonts.addEventListener('loadingdone', () => items.forEach(build));

  /* ================= LOOP ================= */
  const clock = new THREE.Clock();
  const damp = (a, b, k, dt) => a + (b - a) * (1 - Math.exp(-k * dt));
  renderer.setAnimationLoop(() => {
    const dt = Math.min(clock.getDelta(), 0.05);
    shared.uTime.value = clock.elapsedTime;

    // mouse velocity (decays like the reference: ~0.8 per 50ms)
    P.tv *= Math.exp(-dt * 4.5);
    P.v = damp(P.v, P.tv, 6, dt);
    shared.uVelo.value = P.v;
    const mu = shared.uMouse.value;
    mu.x = damp(mu.x < -5000 ? P.x : mu.x, P.x, 10, dt);
    mu.y = damp(mu.y < -5000 ? P.y : mu.y, P.y, 10, dt);

    // scroll smear
    const sv = (window.__lenis && window.__lenis.velocity) || 0;
    shared.uScroll.value = damp(shared.uScroll.value, Math.max(-6, Math.min(6, sv * 0.15)), 8, dt);

    // reel wipe bands (screen px): where each scene is currently uncovered
    const sceneTop = scenes.map(sc => { const r = sc.getBoundingClientRect(); return r.top + insetTop(sc) * r.height; });

    // place planes over their DOM headings
    const vh = innerHeight;
    const op = el => (el && el.style.opacity !== '' ? parseFloat(el.style.opacity) : 1);
    for (const it of items) {
      const open = it.gate ? !!it.gate() : true;
      if (open !== it.open) { it.open = open; it.el.classList.toggle('warp-on', open); }
      if (!open) { it.mesh.visible = false; continue; }
      const r = it.el.getBoundingClientRect();
      const k = it.baseW ? r.width / it.baseW : 1;            // follows scale() on the element
      const w = (it.baseW + it.pad * 2) * k, h = (it.baseH + it.pad * 2) * k;
      const x = r.left - it.pad * k, y = r.top - it.pad * k;
      const vis = y < vh && y + h > 0 && r.width > 0;
      it.mesh.visible = vis;
      if (!vis) continue;
      it.mesh.scale.set(w, h, 1);
      it.mesh.position.set(x + w / 2, -(y + h / 2), 0);
      it.mat.uniforms.uRect.value.set(x, y, w, h);
      it.mat.uniforms.uAlpha.value = op(it.fade) * op(it.el);
      const clip = it.mat.uniforms.uClip.value;
      if (it.sceneIdx >= 0) {
        let y1 = 1e6;
        for (let j = it.sceneIdx + 1; j < scenes.length; j++) y1 = Math.min(y1, sceneTop[j]);
        clip.set(sceneTop[it.sceneIdx], y1);
      } else clip.set(-1e6, 1e6);
    }
    renderer.render(scene, cam);

    // lens follow + squish
    const px = L.x, py = L.y;
    L.x = damp(L.x, L.tx, 14, dt); L.y = damp(L.y, L.ty, 14, dt);
    L.show = damp(L.show, L.target, 9, dt);
    const vx = L.x - px, vy = L.y - py, speed = Math.hypot(vx, vy);
    const sq = Math.min(speed * 0.012, 0.22);
    if (speed > 0.4) L.ang = Math.atan2(vy, vx) * 57.2958;
    const ang = L.ang || 0;
    const s = Math.max(0.0001, L.show);
    lens.style.opacity = L.show.toFixed(3);
    lens.style.setProperty('--ang', ang.toFixed(1) + 'deg');
    lens.style.transform = `translate(${L.x - LENS / 2}px, ${L.y - LENS / 2}px) rotate(${ang}deg) scale(${(1 + sq) * s}, ${(1 - sq) * s}) rotate(${-ang}deg)`;
    handle.style.opacity = L.show.toFixed(3);
    handle.style.transform = `translate(${L.x}px, ${L.y}px) scale(${s})`;
    root.classList.toggle('lens-on', L.show > 0.3);
  });

  window.__bhFX = { items, shared, L };
})();
