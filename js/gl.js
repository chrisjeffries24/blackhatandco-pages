/* Blackhat & Co. — WebGL layer
   1) 3D particle field that morphs between shapes as you scroll:
      globe (hero) -> fedora (services) -> lens (competitive) -> data terrain (case)
      -> noise (process) -> fedora again (contact)
   2) mouse repel + "hold to scan" burst
   3) red tracer trail that follows the pointer (ping-pong render targets)
   Particle ink flips black/white per section so it always contrasts. */
import * as THREE from '../vendor/three.module.min.js';

(function init() {
  const canvas = document.getElementById('gl');
  const root = document.documentElement;
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (!canvas || reduce || root.classList.contains('no-motion')) { if (canvas) canvas.style.display = 'none'; return; }

  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas, antialias: false, alpha: true, powerPreference: 'high-performance' });
  } catch (e) { canvas.style.display = 'none'; return; }

  const isTouch = window.matchMedia('(hover: none), (pointer: coarse)').matches;
  const small = () => window.innerWidth < 800;
  const DPR = Math.min(window.devicePixelRatio || 1, isTouch ? 1.5 : 2);
  renderer.setPixelRatio(DPR);
  renderer.setSize(window.innerWidth, window.innerHeight, false);
  renderer.setClearColor(0x000000, 0);
  renderer.autoClear = false;

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(35, window.innerWidth / window.innerHeight, 0.1, 100);
  camera.position.z = 9;

  /* ---------- deterministic random ---------- */
  let seed = 1337;
  const rnd = () => { seed |= 0; seed = seed + 0x6D2B79F5 | 0; let t = Math.imul(seed ^ seed >>> 15, 1 | seed); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; };

  const N = small() || isTouch ? 6500 : 15000;
  const globe = new Float32Array(N * 3), hat = new Float32Array(N * 3), lens = new Float32Array(N * 3),
        plane = new Float32Array(N * 3), noise = new Float32Array(N * 3), dir = new Float32Array(N * 3);
  const accA = new Float32Array(N * 4), accB = new Float32Array(N), rand = new Float32Array(N);

  const rotX = (v, a) => { const c = Math.cos(a), s = Math.sin(a); const y = v[1] * c - v[2] * s, z = v[1] * s + v[2] * c; v[1] = y; v[2] = z; return v; };
  const rotY = (v, a) => { const c = Math.cos(a), s = Math.sin(a); const x = v[0] * c + v[2] * s, z = -v[0] * s + v[2] * c; v[0] = x; v[2] = z; return v; };
  const put = (arr, i, v) => { arr[i * 3] = v[0]; arr[i * 3 + 1] = v[1]; arr[i * 3 + 2] = v[2]; };
  const golden = Math.PI * (3 - Math.sqrt(5));

  for (let i = 0; i < N; i++) {
    rand[i] = rnd();
    // random unit direction
    const u = rnd() * 2 - 1, th = rnd() * Math.PI * 2, r0 = Math.sqrt(1 - u * u);
    put(dir, i, [r0 * Math.cos(th), u, r0 * Math.sin(th)]);

    // 0) globe — fibonacci sphere with latitude banding
    {
      const y = 1 - (i / (N - 1)) * 2, r = Math.sqrt(1 - y * y), t = golden * i;
      const R = 1.8 + (rnd() - 0.5) * 0.03;
      put(globe, i, [Math.cos(t) * r * R, y * R, Math.sin(t) * r * R]);
      accA[i * 4] = rnd() < 0.035 ? 1 : 0;
    }

    // 1) detective fedora: short snap brim (down at the front, slight lift at the back),
    //    tall tapered oval crown, teardrop crease on top, two front pinches, red band
    {
      const p = rnd(); let v, a = 0;
      const CR = 1.0, CZ = 0.84, H = 1.25;                       // crown radius, oval depth, height
      // crown radius at height h (0..1) and angle t (front = +z = PI/2), with the front pinches
      const crownR = (h, t) => {
        const taper = 1 - 0.13 * h;
        const pinchH = Math.max(0, (h - 0.5) / 0.5);
        const d1 = t - (Math.PI / 2 - 0.62), d2 = t - (Math.PI / 2 + 0.62);
        const pinch = 1 - 0.17 * pinchH * (Math.exp(-(d1 * d1) / 0.09) + Math.exp(-(d2 * d2) / 0.09));
        return CR * taper * pinch;
      };
      if (p < 0.36) { // snap brim
        const R0 = CR * 0.99, R1 = 1.68;
        const r = Math.sqrt(R0 * R0 + rnd() * (R1 * R1 - R0 * R0)), t = rnd() * Math.PI * 2;
        const x = Math.cos(t) * r, z = Math.sin(t) * r * 0.92, k = (r - R0) / (R1 - R0), fz = z / r;
        let y = 0.03 * k;                                           // nearly flat
        if (fz > 0) y -= 0.26 * k * k * fz;                         // snapped down at the front
        else y += 0.12 * k * k * -fz;                               // slight lift at the back
        v = [x, y, z];
      } else if (p < 0.8) { // crown sides
        const h = rnd(), t = rnd() * Math.PI * 2, rr = crownR(h, t);
        // soften the top edge so it rolls into the crease
        const roll = h > 0.88 ? (h - 0.88) / 0.12 : 0;
        const rad = rr * (1 - 0.1 * roll * roll);
        v = [Math.cos(t) * rad, h * H, Math.sin(t) * rad * CZ];
        if (h > 0.04 && h < 0.24) a = 1;                            // red hat band
      } else { // top with teardrop centre crease (deeper toward the front)
        const rn = Math.sqrt(rnd()), t = rnd() * Math.PI * 2, rr = crownR(1, t) * 0.9 * rn;
        const x = Math.cos(t) * rr, z = Math.sin(t) * rr * CZ;
        const front = 0.55 + 0.45 * Math.max(0, Math.min(1, (z + CZ) / (2 * CZ)));
        const crease = 0.34 * Math.exp(-(x * x) / 0.05) * front * (1 - 0.6 * rn * rn);
        v = [x, H - 0.05 - crease - 0.05 * rn * rn, z];
      }
      v[1] -= 0.5; v = v.map(n => n * 1.25); rotX(v, 0.16); rotY(v, -0.55);
      put(hat, i, v); accA[i * 4 + 1] = a;
    }

    // 2) magnifying lens with red pupil
    {
      const p = rnd(); let v, a = 0;
      if (p < 0.58) { // torus ring
        const t = rnd() * Math.PI * 2, f = rnd() * Math.PI * 2, R = 1.15, tube = 0.13;
        v = [(R + tube * Math.cos(f)) * Math.cos(t), (R + tube * Math.cos(f)) * Math.sin(t), tube * Math.sin(f)];
      } else if (p < 0.76) { // glass + pupil
        const r = Math.sqrt(rnd()) * 0.98, t = rnd() * Math.PI * 2;
        v = [Math.cos(t) * r, Math.sin(t) * r, (rnd() - 0.5) * 0.04];
        if (r < 0.26) a = 1;
      } else { // handle
        const s = 1.25 + rnd() * 1.45, t = rnd() * Math.PI * 2, rr = 0.16;
        const ax = Math.SQRT1_2, ay = -Math.SQRT1_2; // direction down-right
        v = [ax * s + Math.cos(t) * rr * ay * -1, ay * s + Math.cos(t) * rr * ax, Math.sin(t) * rr];
        a = 1;
      }
      v[0] -= 0.45; v[1] += 0.45; rotY(v, 0.35);
      put(lens, i, v); accA[i * 4 + 2] = a;
    }

    // 3) data terrain
    {
      let x = (rnd() * 2 - 1) * 3.4, z = (rnd() * 2 - 1) * 2.3;
      if (rnd() < 0.6) { x = Math.round(x / 0.17) * 0.17; z = Math.round(z / 0.17) * 0.17; }
      const y = 0.32 * Math.sin(x * 1.3 + z * 0.7) * Math.cos(z * 1.2) + 0.12 * Math.sin(x * 3.1);
      const v = rotX([x, y, z], 0.62);
      put(plane, i, v); accA[i * 4 + 3] = rnd() < 0.05 ? 1 : 0;
    }

    // 4) noise cloud
    {
      const r = Math.cbrt(rnd()) * 4.6, u2 = rnd() * 2 - 1, t = rnd() * Math.PI * 2, s = Math.sqrt(1 - u2 * u2);
      put(noise, i, [r * s * Math.cos(t) * 1.3, r * u2 * 0.75, r * s * Math.sin(t) * 0.6]);
      accB[i] = rnd() < 0.06 ? 1 : 0;
    }
  }

  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.BufferAttribute(globe, 3));
  geo.setAttribute('aHat', new THREE.BufferAttribute(hat, 3));
  geo.setAttribute('aLens', new THREE.BufferAttribute(lens, 3));
  geo.setAttribute('aPlane', new THREE.BufferAttribute(plane, 3));
  geo.setAttribute('aNoise', new THREE.BufferAttribute(noise, 3));
  geo.setAttribute('aDir', new THREE.BufferAttribute(dir, 3));
  geo.setAttribute('aAccA', new THREE.BufferAttribute(accA, 4));
  geo.setAttribute('aAccB', new THREE.BufferAttribute(accB, 1));
  geo.setAttribute('aRand', new THREE.BufferAttribute(rand, 1));

  const COL = { dark: new THREE.Vector3(0.957, 0.957, 0.945), light: new THREE.Vector3(0.04, 0.04, 0.04) };
  const uniforms = {
    uTime: { value: 0 }, uMorph: { value: 0 }, uSize: { value: small() ? 2.6 : 3.1 }, uDpr: { value: DPR },
    uBurst: { value: 2.2 }, uRepel: { value: 0 }, uAspect: { value: window.innerWidth / window.innerHeight },
    uMouse: { value: new THREE.Vector2(9, 9) }, uAlpha: { value: 0 },
    uColTop: { value: COL.dark.clone() }, uColBot: { value: COL.light.clone() },
    uRed: { value: new THREE.Vector3(0.898, 0.086, 0.11) }, uSplit: { value: 99999 }, uResY: { value: renderer.domElement.height }
  };

  const mat = new THREE.ShaderMaterial({
    uniforms, transparent: true, depthWrite: false, depthTest: false,
    vertexShader: /* glsl */`
      uniform float uTime, uMorph, uSize, uDpr, uBurst, uRepel, uAspect;
      uniform vec2 uMouse;
      attribute vec3 aHat, aLens, aPlane, aNoise, aDir;
      attribute vec4 aAccA; attribute float aAccB; attribute float aRand;
      varying float vAccent; varying float vAlpha;
      vec3 shapePos(int i){ if(i==0) return position; if(i==1) return aHat; if(i==2) return aLens; if(i==3) return aPlane; if(i==4) return aNoise; return aHat; }
      float shapeAcc(int i){ if(i==0) return aAccA.x; if(i==1) return aAccA.y; if(i==2) return aAccA.z; if(i==3) return aAccA.w; if(i==4) return aAccB; return aAccA.y; }
      void main(){
        float m = clamp(uMorph, 0.0, 4.9999);
        int b = int(floor(m)); float f = fract(m);
        float t = smoothstep(aRand * 0.45, aRand * 0.45 + 0.55, f);
        vec3 p = mix(shapePos(b), shapePos(b + 1), t);
        float acc = mix(shapeAcc(b), shapeAcc(b + 1), step(0.5, t));
        p += aDir * sin(t * 3.14159) * 0.9;                      // transition flare
        p += aDir * sin(uTime * 1.3 + aRand * 40.0) * 0.022;      // breathing
        p += aDir * uBurst * (1.0 + aRand * 1.8);                // hold-to-scan burst
        vec4 mv = modelViewMatrix * vec4(p, 1.0);
        vec4 clip = projectionMatrix * mv;
        vec2 ndc = clip.xy / clip.w;
        vec2 dd = (ndc - uMouse) * vec2(uAspect, 1.0);
        float d = length(dd);
        float push = smoothstep(0.38, 0.0, d) * uRepel;
        mv.xy += normalize(dd + 1e-5) * push * 0.55 * (-mv.z / 9.0);
        gl_Position = projectionMatrix * mv;
        float size = uSize * (0.5 + aRand * 0.9) * (1.0 + acc * 0.5);
        gl_PointSize = size * uDpr * (9.0 / -mv.z);
        vAccent = max(acc, step(0.25, push));
        vAlpha = 0.5 + aRand * 0.5;
      }`,
    fragmentShader: /* glsl */`
      uniform vec3 uColTop, uColBot, uRed; uniform float uSplit, uResY, uAlpha;
      varying float vAccent; varying float vAlpha;
      void main(){
        float d = length(gl_PointCoord - 0.5);
        float a = smoothstep(0.5, 0.16, d);
        if (a < 0.01) discard;
        float yTop = uResY - gl_FragCoord.y;
        vec3 ink = yTop < uSplit ? uColTop : uColBot;
        vec3 col = mix(ink, uRed, step(0.5, vAccent));
        gl_FragColor = vec4(col, a * uAlpha * vAlpha);
      }`
  });

  const points = new THREE.Points(geo, mat);
  const group = new THREE.Group();
  group.add(points);
  scene.add(group);

  /* ---------- tracer trail (ping-pong) ---------- */
  const ortho = new THREE.OrthographicCamera(-1, 1, 1, -1, 0, 1);
  const quad = new THREE.PlaneGeometry(2, 2);
  const useTrail = !isTouch;
  let rtA, rtB, simScene, dispScene, simMat, dispMat;
  const trail = { x: 0.5, y: 0.5, px: 0.5, py: 0.5, strength: 0 };
  const rtSize = () => [Math.max(2, Math.floor(window.innerWidth * 0.5)), Math.max(2, Math.floor(window.innerHeight * 0.5))];
  if (useTrail) {
    const [w, h] = rtSize();
    const opts = { type: THREE.HalfFloatType, minFilter: THREE.LinearFilter, magFilter: THREE.LinearFilter, depthBuffer: false };
    rtA = new THREE.WebGLRenderTarget(w, h, opts); rtB = new THREE.WebGLRenderTarget(w, h, opts);
    simMat = new THREE.ShaderMaterial({
      uniforms: { uPrev: { value: null }, uMouse: { value: new THREE.Vector2(.5, .5) }, uPrevMouse: { value: new THREE.Vector2(.5, .5) },
                  uAspect: { value: window.innerWidth / window.innerHeight }, uStrength: { value: 0 }, uRadius: { value: 0.022 } },
      vertexShader: 'varying vec2 vUv; void main(){ vUv = uv; gl_Position = vec4(position.xy, 0.0, 1.0); }',
      fragmentShader: /* glsl */`
        uniform sampler2D uPrev; uniform vec2 uMouse, uPrevMouse; uniform float uAspect, uStrength, uRadius;
        varying vec2 vUv;
        float seg(vec2 p, vec2 a, vec2 b){ vec2 pa = p - a, ba = b - a; float h = clamp(dot(pa, ba) / max(dot(ba, ba), 1e-6), 0.0, 1.0); return length(pa - ba * h); }
        void main(){
          float prev = texture2D(uPrev, vUv + vec2(0.0, -0.0014)).r * 0.955;
          vec2 asp = vec2(uAspect, 1.0);
          float d = seg(vUv * asp, uPrevMouse * asp, uMouse * asp);
          float splat = smoothstep(uRadius, 0.0, d) * uStrength;
          gl_FragColor = vec4(min(prev + splat, 1.0), 0.0, 0.0, 1.0);
        }`,
      depthTest: false, depthWrite: false
    });
    dispMat = new THREE.ShaderMaterial({
      uniforms: { uTrail: { value: null }, uRed: { value: uniforms.uRed.value } },
      vertexShader: 'varying vec2 vUv; void main(){ vUv = uv; gl_Position = vec4(position.xy, 0.0, 1.0); }',
      fragmentShader: /* glsl */`
        uniform sampler2D uTrail; uniform vec3 uRed; varying vec2 vUv;
        void main(){
          float v = texture2D(uTrail, vUv).r;
          float a = smoothstep(0.04, 0.6, v);
          vec3 col = mix(uRed, vec3(1.0, 0.42, 0.42), smoothstep(0.85, 1.0, v) * 0.6);
          gl_FragColor = vec4(col, a * 0.92);
        }`,
      transparent: true, depthTest: false, depthWrite: false
    });
    simScene = new THREE.Scene(); simScene.add(new THREE.Mesh(quad, simMat));
    dispScene = new THREE.Scene(); dispScene.add(new THREE.Mesh(quad, dispMat));
  }

  /* ---------- pointer ---------- */
  const mouse = { x: 0, y: 0, nx: 9, ny: 9, last: 0 };
  window.addEventListener('pointermove', e => {
    mouse.x = e.clientX; mouse.y = e.clientY; mouse.last = performance.now();
    mouse.nx = (e.clientX / window.innerWidth) * 2 - 1; mouse.ny = -(e.clientY / window.innerHeight) * 2 + 1;
    trail.x = e.clientX / window.innerWidth; trail.y = 1 - e.clientY / window.innerHeight;
  }, { passive: true });

  // hold to scan (hero only)
  const hero = document.querySelector('.hero');
  let scanning = false;
  const setScan = on => { scanning = on; hero && hero.classList.toggle('is-scanning', on); };
  if (hero) {
    hero.addEventListener('pointerdown', e => { if (!e.target.closest('a,button')) setScan(true); });
    window.addEventListener('pointerup', () => setScan(false));
    window.addEventListener('pointercancel', () => setScan(false));
  }

  /* ---------- per-section states ---------- */
  // m: shape index, x/y: offset as a fraction of the visible width/height, s: scale, a: opacity
  // spin: 1 = idle rotation, 0 = settle facing the camera (flat shapes like the lens)
  const STATES = {
    hero:     { m: 0, x: 0.22, y: 0.0, my: -0.3, s: 1.0, a: 1.0, spin: 1 },
    marquee:  { m: 0, x: 0.22, y: 0.0, my: -0.3, s: 1.0, a: 1.0, spin: 1 },
    reel:     { m: 1, x: 0.0, y: 0.0, s: 1.0, a: 0.0, spin: 1 },
    services: { m: 1, x: 0.39, y: 0.31, s: 0.44, a: 0.9, spin: 0 },
    comp:     { m: 2, x: 0.26, y: 0.02, s: 0.95, a: 0.85, spin: 0 },
    case:     { m: 3, x: 0.0, y: -0.12, s: 1.15, a: 0.55, spin: 1 },
    process:  { m: 4, x: 0.0, y: 0.0, s: 1.0, a: 0.5, spin: 1 },
    contact:  { m: 5, x: 0.38, y: 0.3, s: 0.42, a: 0.45, spin: 0 },
    footer:   { m: 5, x: 0.0, y: 0.08, s: 0.85, a: 0.6, spin: 0 }
  };
  const blocks = [
    ['.hero', 'hero', 'dark'], ['.marquee', 'marquee', 'light'], ['.reel', 'reel', 'dark'], ['.services', 'services', 'light'],
    ['.comp', 'comp', 'dark'], ['.case', 'case', 'light'], ['.process', 'process', 'dark'], ['.contact', 'contact', 'light'], ['.footer', 'footer', 'dark']
  ].map(([sel, key, theme]) => ({ el: document.querySelector(sel), key, theme })).filter(b => b.el);

  const cur = { m: 0, x: STATES.hero.x, y: 0, s: 1, a: 0, burst: 2.2, repel: 0, rx: 0, ry: 0, spin: 0 };
  let introStarted = false;
  window.addEventListener('bh:intro', () => { introStarted = true; });
  setTimeout(() => { introStarted = true; }, 5000); // never stay exploded

  function sectionState() {
    const vh = window.innerHeight, mid = vh * 0.5;
    let top = blocks[0], next = null, center = blocks[0];
    for (let i = 0; i < blocks.length; i++) {
      const r = blocks[i].el.getBoundingClientRect();
      if (r.top <= 0 && r.bottom > 0) { top = blocks[i]; next = blocks[i + 1] || null; }
      if (r.top <= mid && r.bottom > mid) center = blocks[i];
    }
    let split = vh * 4;
    if (next) { const nt = next.el.getBoundingClientRect().top; if (nt > 0 && nt < vh) split = nt; }
    return { top, next, center, split };
  }

  /* ---------- resize ---------- */
  function resize() {
    const w = window.innerWidth, h = window.innerHeight;
    renderer.setSize(w, h, false);
    camera.aspect = w / h; camera.updateProjectionMatrix();
    uniforms.uAspect.value = w / h; uniforms.uResY.value = renderer.domElement.height;
    uniforms.uSize.value = small() ? 2.6 : 3.1;
    if (useTrail) { const [rw, rh] = rtSize(); rtA.setSize(rw, rh); rtB.setSize(rw, rh); simMat.uniforms.uAspect.value = w / h; }
  }
  window.addEventListener('resize', resize);

  /* ---------- case-file markers on the globe ---------- */
  // Each dot is a published case file. Hover, focus or tap a dot for "0515 · headline"; click opens the file.
  const R_GLOBE = 1.8;
  const MARKS = [
    { n: '0515', h: 'China is 70% of the accounts Google removed. It is 12% of the campaigns.', u: '/case-influence-takedowns.html', lat: 28, lon: 10 },
    { n: '0503', h: 'Your dog gets 10 to 14 years. No ageing drug has been shown to add a day.', u: '/case-dog-ageing.html', lat: -22, lon: 55 },
    { n: '0526', h: 'Only 17% of data breaches are reported within 30 days.', u: '/case-wa-breach-lag.html', lat: 48, lon: 100 },
    { n: '0505', h: 'They said vegan pet food could kill. They didn\u2019t mention the pet food company.', u: '/case-vegan-dog-food.html', lat: -8, lon: 150 },
    { n: '0514', h: 'Our first alert rules never raised a false alarm. They missed 9 of 14 threats.', u: '/case-watchpost.html', lat: 30, lon: 195 },
    { n: '0512', h: '93% of federal mail domains reject spoofed email. The rest of .gov: 40%.', u: '/case-gov-dmarc.html', lat: -36, lon: 240 },
    { n: '0507', h: 'A 90% heart scare over melatonin. A year on, no full study.', u: '/case-melatonin-heart-failure.html', lat: 14, lon: 285 },
    { n: '0508', h: 'Microsoft Teams in the name. A Brazilian bank\u2019s login page behind it.', u: '/case-teams-names-bank-kit.html', lat: 52, lon: 325 },
    { n: '0544', h: '110 million Anthropic shares were sold short. FINRA\u2019s first count.', u: '/case-short-interest-anthropic-nvidia.html', lat: -50, lon: 345 }
  ];
  const marksOn = hero && !small() ? true : !!hero;
  let marksEl = null;
  if (hero) {
    marksEl = document.createElement('div');
    marksEl.className = 'gmarks';
    marksEl.setAttribute('aria-label', 'Case files on the globe');
    MARKS.forEach(m => {
      const la = m.lat * Math.PI / 180, lo = m.lon * Math.PI / 180;
      m.local = new THREE.Vector3(R_GLOBE * Math.cos(la) * Math.sin(lo), R_GLOBE * Math.sin(la), R_GLOBE * Math.cos(la) * Math.cos(lo));
      const a = document.createElement('a');
      a.className = 'gm'; a.href = m.u;
      a.setAttribute('aria-label', 'Case file ' + m.n + ': ' + m.h);
      a.innerHTML = '<i class="gm__dot"></i><span class="gm__lab"><b>' + m.n + '</b><em>' + m.h + '</em></span>';
      if (isTouch) a.addEventListener('click', e => {
        if (!a.classList.contains('is-open')) { e.preventDefault(); marksEl.querySelectorAll('.is-open').forEach(x => x.classList.remove('is-open')); a.classList.add('is-open'); }
      });
      m.el = a; marksEl.appendChild(a);
    });
    document.body.appendChild(marksEl);
    document.addEventListener('pointerdown', e => { if (!e.target.closest('.gm')) marksEl.querySelectorAll('.is-open').forEach(x => x.classList.remove('is-open')); });
  }
  const _v = new THREE.Vector3();
  const smooth01 = (a, b, x) => { const k = Math.min(1, Math.max(0, (x - a) / (b - a))); return k * k * (3 - 2 * k); };
  function updateMarks(fadeIn) {
    if (!marksEl) return;
    const hb = hero.getBoundingClientRect();
    // only while the globe is the hero shape and the hero is on screen
    const vis = smooth01(0.3, 0.05, cur.m) * smooth01(0.15, 0.55, hb.bottom / window.innerHeight) * smooth01(0.6, 1, fadeIn) * (1 - Math.min(1, cur.burst * 0.6));
    marksEl.style.opacity = vis.toFixed(3);
    marksEl.style.visibility = vis < 0.02 ? 'hidden' : 'visible';
    if (vis < 0.02) return;
    group.updateMatrixWorld(true);
    const W = window.innerWidth, H = window.innerHeight;
    for (const m of MARKS) {
      _v.copy(m.local).applyMatrix4(group.matrixWorld);
      const facing = (_v.z - group.position.z) / (R_GLOBE * cur.s);
      _v.project(camera);
      const x = (_v.x * 0.5 + 0.5) * W, y = (-_v.y * 0.5 + 0.5) * H - hb.top * 0;
      const a = smooth01(0.12, 0.5, facing);
      m.el.style.transform = 'translate3d(' + x.toFixed(1) + 'px,' + y.toFixed(1) + 'px,0)';
      m.el.style.opacity = a.toFixed(2);
      m.el.style.pointerEvents = a > 0.6 ? 'auto' : 'none';
      m.el.classList.toggle('gm--left', x > W * 0.55);
      m.el.tabIndex = a > 0.6 ? 0 : -1;
    }
  }

  /* ---------- loop ---------- */
  const clock = new THREE.Clock();
  const damp = (a, b, k, dt) => a + (b - a) * (1 - Math.exp(-k * dt));
  const visH = 2 * Math.tan((camera.fov * Math.PI / 180) / 2) * camera.position.z;

  renderer.setAnimationLoop(() => {
    const dt = Math.min(clock.getDelta(), 0.05);
    const t = clock.elapsedTime;
    uniforms.uTime.value = t;

    const st = sectionState();
    const target = STATES[st.center.key] || STATES.hero;
    const mob = small();
    const visW = visH * camera.aspect;

    cur.m = damp(cur.m, target.m, 1.6, dt);
    cur.x = damp(cur.x, mob ? 0 : target.x * visW, 2.4, dt);
    cur.y = damp(cur.y, (mob ? (target.my !== undefined ? target.my : target.y * 0.5) : target.y) * visH, 2.4, dt);
    cur.s = damp(cur.s, target.s * (mob ? 0.72 : 1), 2.4, dt);
    cur.a = damp(cur.a, introStarted ? target.a * (mob ? 0.45 : 1) : 0.35, 3, dt);
    cur.burst = damp(cur.burst, !introStarted ? 2.2 : scanning ? 1.4 : 0, scanning ? 6 : 1.8, dt);
    const active = !isTouch && performance.now() - mouse.last < 1600;
    cur.repel = damp(cur.repel, active ? 1 : 0, 3, dt);

    // rotation: idle spin + scroll velocity + pointer tilt
    const vel = (window.__lenis && window.__lenis.velocity) || 0;
    if (target.spin) cur.spin += dt * 0.12 + vel * 0.0009;
    else { const TAU = Math.PI * 2; cur.spin = damp(cur.spin, Math.round(cur.spin / TAU) * TAU + Math.sin(t * 0.5) * 0.25, 2, dt); }
    cur.rx = damp(cur.rx, isTouch ? 0 : mouse.ny * 0.22, 2.5, dt);
    cur.ry = damp(cur.ry, isTouch ? 0 : mouse.nx * 0.35, 2.5, dt);
    group.rotation.set(cur.rx, cur.spin + cur.ry, 0);
    group.position.set(cur.x, cur.y, 0);
    group.scale.setScalar(cur.s);

    uniforms.uMorph.value = cur.m;
    uniforms.uBurst.value = cur.burst;
    uniforms.uRepel.value = cur.repel;
    uniforms.uAlpha.value = cur.a;
    uniforms.uMouse.value.set(mouse.nx, mouse.ny);
    uniforms.uColTop.value.copy(COL[st.top.theme]);
    uniforms.uColBot.value.copy(COL[st.next ? st.next.theme : st.top.theme]);
    uniforms.uSplit.value = st.split * DPR;

    updateMarks(cur.a / Math.max(0.01, (target.a * (mob ? 0.45 : 1))));

    // trail sim
    if (useTrail) {
      const speed = Math.hypot(trail.x - trail.px, trail.y - trail.py);
      trail.strength = damp(trail.strength, Math.min(speed * 60, 1), 12, dt);
      simMat.uniforms.uPrev.value = rtA.texture;
      simMat.uniforms.uMouse.value.set(trail.x, trail.y);
      simMat.uniforms.uPrevMouse.value.set(trail.px, trail.py);
      simMat.uniforms.uStrength.value = trail.strength;
      renderer.setRenderTarget(rtB); renderer.render(simScene, ortho);
      [rtA, rtB] = [rtB, rtA];
      trail.px = trail.x; trail.py = trail.y;
    }

    renderer.setRenderTarget(null);
    renderer.clear();
    renderer.render(scene, camera);
    if (useTrail) { dispMat.uniforms.uTrail.value = rtA.texture; renderer.render(dispScene, ortho); }
  });

  window.__bhGL = { uniforms, cur, setScan };
})();
