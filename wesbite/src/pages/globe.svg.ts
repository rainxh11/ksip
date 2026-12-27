import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import atlas from 'world-atlas/land-110m.json';

// Project Natural Earth onto the near hemisphere once, at build time.
// Sampling each coastline by latitude keeps the dots aligned with the graticule.
const land = atlas as unknown as Topology<{ land: GeometryCollection }>;
const polygons = feature(land, land.objects.land).features.flatMap(({ geometry: g }) =>
  g.type === 'MultiPolygon' ? g.coordinates : g.type === 'Polygon' ? [g.coordinates] : []
);
const rad = Math.PI / 180;
const tilt = -14 * rad;
const roll = -11 * rad;
const R = 940, cx = 810, cy = 1340;

function project(lon: number, lat: number) {
  const phi = lat * rad, lambda = (lon - 28) * rad;
  const across = Math.cos(phi) * Math.cos(lambda);
  const x = Math.cos(phi) * Math.sin(lambda);
  const y = Math.sin(tilt) * across - Math.cos(tilt) * Math.sin(phi);
  const depth = Math.sin(tilt) * Math.sin(phi) + Math.cos(tilt) * across;
  const u = cx + R * (Math.cos(roll) * x - Math.sin(roll) * y);
  const v = cy + R * (Math.sin(roll) * x + Math.cos(roll) * y);
  if (depth <= 0 || u < -5 || u > 1605 || v > 785) return;
  return u.toFixed(1) + ' ' + v.toFixed(1);
}

function landDots() {
  const dots: string[] = [];
  for (let lat = 77; lat > -6; lat -= 0.42) {
    const step = 0.34 / Math.cos(lat * rad);
    for (const [ring] of polygons) {
      const crossings: number[] = [];
      for (let i = 1; i < ring.length; i++) {
        const [x1, y1] = ring[i-1], [x2, y2] = ring[i];
        if ((y1 > lat) !== (y2 > lat)) {
          crossings.push(x1 + (lat - y1) * (x2 - x1) / (y2 - y1));
        }
      }
      crossings.sort((a,b) => a - b);
      for (let i = 0; i < crossings.length; i += 2) {
        for (let x = Math.ceil(crossings[i] / step); x * step < crossings[i+1]; x++) {
          const point = project(x * step, lat);
          if (point) dots.push('M' + point + 'h.1');
        }
      }
    }
  }
  return dots.join('');
}

function grid() {
  const lines: string[] = [];
  function trace(points: (string | undefined)[]) {
    let pen = 'M';
    for (const point of points) {
      if (point) {
        lines.push(pen + point);
        pen = 'L';
      } else pen = 'M';
    }
  }
  for (let x = -62; x <= 118; x += 10)
    trace(Array.from({length: 95}, (_, i) => project(x, 80 - i)));
  for (let y = 0; y < 80; y += 8)
    trace(Array.from({length: 181}, (_, i) => project(i - 62, y)));
  return lines.join('');
}

const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="3200" height="1560" viewBox="0 0 1600 780">
<defs>
  <radialGradient id="sea">
    <stop offset=".48" stop-color="#042038"/>
    <stop offset=".88" stop-color="#063e59"/>
    <stop offset=".96" stop-color="#085a7a"/>
    <stop offset=".995" stop-color="#109abd"/>
    <stop offset="1" stop-color="#5ceaff"/>
  </radialGradient>
  <radialGradient id="atmosphere">
    <stop offset=".86" stop-color="#00b9ff" stop-opacity=".85"/>
    <stop offset=".92" stop-color="#00affa" stop-opacity=".24"/>
    <stop offset="1" stop-color="#00cffa" stop-opacity="0"/>
  </radialGradient>
  <linearGradient id="earth" x2="0" y2="1">
    <stop stop-color="#6af5ff"/><stop offset=".42" stop-color="#22d2ed"/><stop offset="1" stop-color="#1685a9"/>
  </linearGradient>
</defs>
<circle cx="${cx}" cy="${cy}" r="1080" fill="url(#atmosphere)"/>
<circle cx="${cx}" cy="${cy}" r="${R}" fill="url(#sea)"/>
<path d="${grid()}" fill="none" stroke="#61eaff" stroke-width=".85" opacity=".39"/>
<path d="${landDots()}" stroke-linecap="round" stroke="url(#earth)" stroke-width="2.6" opacity=".82"/>
<circle cx="${cx}" cy="${cy}" r="${R + 9}" fill="none" stroke="#2fe1fd" opacity=".5"/>
</svg>`;

export function GET() {
  return new Response(svg, {headers: {'Content-Type': 'image/svg+xml'}});
}
