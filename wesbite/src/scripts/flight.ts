import {
  AdditiveBlending, BufferAttribute, BufferGeometry, CanvasTexture, CatmullRomCurve3,
  DoubleSide, DynamicDrawUsage, Group, LineBasicMaterial, LineSegments, Mesh, MeshBasicMaterial,
  OrthographicCamera, PlaneGeometry, Scene, Sprite, SpriteMaterial, SRGBColorSpace, type Texture,
  Vector3, WebGLRenderer,
} from 'three';

const width = 1200, height = 780;
const shoulder = new Vector3(.884, .468, 0).normalize();
const tau = Math.PI * 2;

// Taper the three colors of the split tail to a transparent point.
// These triangles move in the bird's local space, including during a bank.
function wake() {
  const geometry = new BufferGeometry();
  const positions: number[] = [], colors: number[] = [];
  for (const [y, length, r, g, b] of [
    [-117, 655, 0, .92, 1], [-137, 745, 1, .35, .01], [-157, 590, 0, .65, .95],
  ]) {
    positions.push(-190, y + 6, 0, -190, y - 6, 0, -length, y - .48 * (length - 190), 0);
    colors.push(r,g,b,.92, r,g,b,.65, r,g,b,0);
  }
  geometry.setAttribute('position',new BufferAttribute(new Float32Array(positions),3));
  geometry.setAttribute('color',new BufferAttribute(new Float32Array(colors),4));
  return new Mesh(geometry,new MeshBasicMaterial({
    vertexColors:true, transparent:true, blending:AdditiveBlending, depthWrite:false,
    side:DoubleSide, forceSinglePass:true,
  }));
}

// Keep the bill and body steady. Both wings hinge along the bird's
// longitudinal axis, with the far wing behind the breast in camera space.
function kingfisher(textures: Texture[], geometry: PlaneGeometry, layer: number) {
  const group = new Group();
  const joints = textures.map((map, i) => {
    const material = new MeshBasicMaterial({
      map, transparent: true, side: DoubleSide, depthWrite: false, forceSinglePass: true,
    });
    const plane = new Mesh(geometry, material);
    const joint = new Group();
    joint.position.set(11, -8, 0);
    plane.position.copy(joint.position).negate();
    plane.renderOrder = layer + i;
    joint.add(plane);
    group.add(joint);
    return joint;
  });
  function flap(phase: number, span: number) {
    const down = .5 - .5 * Math.cos(phase);
    joints[2].quaternion.setFromAxisAngle(shoulder, .11 + down * span);
    joints[0].quaternion.setFromAxisAngle(shoulder, -.25 + down * (span + .22));
  }
  return { group, flap };
}

// Map a light to each of the SVG's exact projected routes. Sample once,
// so the animation loop never calls into the browser's layout engine.
function beacons(root: HTMLElement, scene: Scene) {
  const buffer = document.createElement('canvas');
  buffer.width = buffer.height = 64;
  const pen = buffer.getContext('2d')!;
  const glow = pen.createRadialGradient(32, 32, 0, 32, 32, 32);
  glow.addColorStop(0, '#fff');
  glow.addColorStop(.14, '#fff');
  glow.addColorStop(.25, '#ffffffac');
  glow.addColorStop(1, '#ffffff00');
  pen.fillStyle = glow;
  pen.fillRect(0, 0, 64, 64);
  const map = new CanvasTexture(buffer);
  return [...root.querySelectorAll<SVGPathElement>('.route')].map((path,i) => {
    const length = path.getTotalLength();
    const route = new CatmullRomCurve3(Array.from({length:32}, (_,j) => {
      const point = path.getPointAtLength(j * length/31);
      return new Vector3(point.x, height - point.y, 0);
    }));
    const light = new Sprite(new SpriteMaterial({
      color: getComputedStyle(path).color,
      map, blending: AdditiveBlending, depthWrite:false,
    }));
    light.scale.setScalar(i % 3 ? 18 : 24);
    scene.add(light);
    return (time: number) => {
      const position = (i * .317 + time * (128 + 53 * (i%4)) / length) % 1;
      route.getPoint(i % 2 ? position : 1 - position, light.position);
    };
  });
}

function slipstream(scene: Scene) {
  const count = 106;
  const geometry = new BufferGeometry();
  const positions = new BufferAttribute(new Float32Array(6 * count), 3);
  positions.setUsage(DynamicDrawUsage);
  const colors = new BufferAttribute(new Float32Array(8 * count), 4);
  for (let i=0; i<count; i++) {
    const power = i%6 === 0 ? .8 : .22;
    if (i%9 === 0) colors.setXYZW(2*i, 1, .28, .01, power);
    else colors.setXYZW(2*i, .03, .85, 1, power);
  }
  geometry.setAttribute('position', positions);
  geometry.setAttribute('color', colors);
  const lines = new LineSegments(geometry, new LineBasicMaterial({
    vertexColors:true, transparent:true, opacity:.72, blending:AdditiveBlending, depthWrite:false,
  }));
  lines.frustumCulled = false;
  scene.add(lines);
  return (time: number) => {
    for (let i=0; i<count; i++) {
      const travel = (time * (320 + 65*(i%11)) + i*351.73) % 1350;
      const x = 1360 - travel, y = 1050 - ((i*174.73)%980) - travel*.46;
      const size = 6 + i%13 * 6;
      positions.setXYZ(i*2, x, y, 0);
      positions.setXYZ(i*2+1, x+size, y+size*.46, 0);
    }
    positions.needsUpdate = true;
  };
}

export async function startFlight(sky: HTMLElement, button: HTMLButtonElement, context: WebGL2RenderingContext) {
  const canvas = sky.querySelector('canvas')!;
  const still = sky.querySelector<HTMLElement>('.flock')!;
  const textures = await Promise.all([...still.querySelectorAll<HTMLImageElement>('.bird:first-child img')].map(async img => {
    await img.decode();
    // Rasterize at the intrinsic SVG resolution. Using the displayed image
    // directly makes WebGL uploads depend on its current CSS box.
    const source = document.createElement('canvas');
    source.width = img.naturalWidth;
    source.height = img.naturalHeight;
    source.getContext('2d')!.drawImage(img, 0, 0, source.width, source.height);
    const texture = new CanvasTexture(source);
    texture.colorSpace = SRGBColorSpace;
    texture.needsUpdate = true;
    return texture;
  }));
  const renderer = new WebGLRenderer({ canvas, context, alpha:true });
  const scene = new Scene();
  const camera = new OrthographicCamera(0, width, height, 0, 1, 1800);
  camera.position.z = 850;
  const geometry = new PlaneGeometry(600,460);
  const updates = [...beacons(sky,scene), slipstream(scene)];
  const trail = wake();

  // The camera travels with the lead group. Smaller birds return to
  // their start points outside the crop.
  const formation = [...still.querySelectorAll<HTMLElement>('[data-flight]')];
  formation.forEach((el, i) => {
    const [x,y,size] = el.dataset.flight!.split(' ').map(Number);
    const { group, flap } = kingfisher(textures, geometry, i ? 20+i*3 : 100);
    group.add(trail.clone());
    group.scale.setScalar(size / 600);
    scene.add(group);
    updates.push(time => {
      const t = time * (i ? 1.32 : .86) + i * 2.31;
      group.position.x = x + Math.sin(t*.81) * (i ? 22 : 12);
      group.position.y = height - y + Math.cos(t*1.3) * (i ? 19 : 10);
      group.rotation.z = Math.sin(t*1.48) * (i ? .126 : .046) - (i%3)*.055;
      if (i) {
        flap(tau * (time * (1.42 + i*.09) + i*.31), 1.06);
      } else {
        // A pair of strokes followed by a glide.
        const beat = Math.min(2,(time % 4.8) * 1.05);
        flap(beat * tau, .91);
      }
    });
  });

  for (let i=0; i<6; i++) {
    const { group, flap } = kingfisher(textures, geometry, 1+i*3);
    group.add(trail.clone());
    scene.add(group);
    const depth = (i%3) * 38;
    const lane = new CatmullRomCurve3([
      new Vector3(130, -depth, 0), new Vector3(575,105+depth,0),
      new Vector3(890,185+depth,0), new Vector3(1320,318+depth*1.4,0)
    ]);
    updates.push(time => {
      const u = (time * .34 + i/6 + .026*Math.sin(time*1.5 + i)) % 1;
      lane.getPoint(u,group.position);
      group.rotation.z = .14 * Math.sin(u*tau) - .07;
      group.scale.setScalar((.043 + .009*(i%3)) * (1+u));
      flap(tau * (time*2.2 + i*.17),1.16);
    });
  }

  let elapsed = 0, previous = 0, frame = 0;
  let visible = false, available = true;
  const motion = matchMedia('(prefers-reduced-motion: reduce)');
  let paused = motion.matches;

  function draw() {
    for (const update of updates) update(elapsed);
    renderer.render(scene, camera);
  }
  function tick(now: number) {
    elapsed += Math.max(0, Math.min((now - previous) / 1000, .1));
    previous = now;
    draw();
    frame = requestAnimationFrame(tick);
  }
  function sync() {
    cancelAnimationFrame(frame);
    button.setAttribute('aria-label', paused ? 'Play animation' : 'Pause animation');
    button.dataset.paused = String(paused);
    if (available && visible && !paused && !document.hidden) {
      previous = performance.now();
      frame = requestAnimationFrame(tick);
    }
  }
  function fit() {
    const ratio = Math.min(devicePixelRatio, 1.75, 1750 / sky.clientWidth);
    renderer.setSize(sky.clientWidth * ratio, sky.clientHeight * ratio, false);
    draw();
    sync();
  }
  fit();
  still.hidden = true;
  canvas.hidden = false;
  button.hidden = false;
  button.addEventListener('click', () => { paused = !paused; sync(); });
  motion.addEventListener('change', () => { paused = motion.matches; sync(); });
  document.addEventListener('visibilitychange', sync);
  new ResizeObserver(fit).observe(sky);
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    sync();
  }).observe(sky.parentElement!);
  canvas.addEventListener('webglcontextlost', () => {
    available = false;
    sync();
    still.hidden = false;
    canvas.hidden = true;
    button.hidden = true;
  });
  canvas.addEventListener('webglcontextrestored', () => {
    available = true;
    fit();
    still.hidden = true;
    canvas.hidden = false;
    button.hidden = false;
  });
}
