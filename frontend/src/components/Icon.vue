<script setup>
// SF-Symbols-artige Linien-Icons (eigene, schlichte SVG-Pfade)
defineProps({ name: String })
const P = {
  gauge: 'M3 13a7 7 0 1 1 14 0M10 13l3.5-4M10 13h0',
  grid: 'M3 3h6v6H3zM11 3h6v6h-6zM3 11h6v6H3zM11 11h6v6h-6z',
  network: 'M10 3v4M10 13v4M4 10H3m14 0h-1M5 5l2 2m6 6 2 2M5 15l2-2m6-6 2-2M10 7a3 3 0 1 1 0 6 3 3 0 0 1 0-6z',
  layers: 'M10 3 2.5 7 10 11l7.5-4L10 3zM2.5 10.5 10 14.5l7.5-4M2.5 14 10 18l7.5-4',
  tag: 'M3 3h7l7 7-7 7-7-7V3zM7 7h0',
  server: 'M3 4h14v5H3zM3 11h14v5H3zM6 6.5h0M6 13.5h0',
  globe: 'M10 2.5a7.5 7.5 0 1 1 0 15 7.5 7.5 0 0 1 0-15zM2.5 10h15M10 2.5c2.2 2.1 3 4.6 3 7.5s-.8 5.4-3 7.5c-2.2-2.1-3-4.6-3-7.5s.8-5.4 3-7.5z',
  arrows: 'M3 7h12l-3-3M17 13H5l3 3',
  shield: 'M10 2.5 3.5 5v5c0 4 2.8 6.6 6.5 7.5 3.7-.9 6.5-3.5 6.5-7.5V5L10 2.5zM7 10l2 2 4-4',
  chart: 'M3 17h14M5 14V9M9 14V5M13 14v-3M17 14V7',
  bolt: 'M11 2 4 11h5l-1 7 7-9h-5l1-7z',
  list: 'M7 5h10M7 10h10M7 15h10M3.5 5h0M3.5 10h0M3.5 15h0',
  gear: 'M10 7a3 3 0 1 1 0 6 3 3 0 0 1 0-6zM10 2v2m0 12v2M2 10h2m12 0h2M4.3 4.3l1.4 1.4m8.6 8.6 1.4 1.4M4.3 15.7l1.4-1.4m8.6-8.6 1.4-1.4',
  people: 'M7 9a3 3 0 1 1 0-6 3 3 0 0 1 0 6zM1.5 17c0-3 2.5-5 5.5-5s5.5 2 5.5 5M13.5 9a2.5 2.5 0 1 0 0-5M14 12c2.5.3 4.5 2.2 4.5 5',
  key: 'M12.5 3a4.5 4.5 0 1 1-3.9 6.8L3 15.5V18h3v-2h2v-2h2l.6-.6A4.5 4.5 0 0 1 12.5 3zM14 6.5h0',
  archive: 'M2.5 4h15v4h-15zM4 8v9h12V8M8 11h4',
  person: 'M10 10a3.5 3.5 0 1 1 0-7 3.5 3.5 0 0 1 0 7zM3 18c0-3.5 3-6 7-6s7 2.5 7 6',
  plus: 'M10 4v12M4 10h12',
  trash: 'M4 6h12M8 6V4h4v2M5.5 6l1 11h7l1-11',
  pencil: 'M13.5 3.5l3 3L7 16H4v-3l9.5-9.5z',
  search: 'M8.5 3a5.5 5.5 0 1 1 0 11 5.5 5.5 0 0 1 0-11zM12.5 12.5 17 17',
  chevron: 'M7 4l6 6-6 6',
  folder: 'M2.5 5.5a1 1 0 0 1 1-1h4l2 2h7a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1h-13a1 1 0 0 1-1-1v-10z',
  refresh: 'M16 10a6 6 0 1 1-1.8-4.3M16 3v4h-4',
  logout: 'M8 3H4v14h4M12 6l4 4-4 4M16 10H8',
  download: 'M10 3v10m-4-4 4 4 4-4M3 17h14',
  upload: 'M10 15V5m-4 4 4-4 4 4M3 17h14',
  radar: 'M10 10l5-5M10 2.5a7.5 7.5 0 1 0 7.5 7.5M10 6a4 4 0 1 0 4 4',
  play: 'M6 4l10 6-10 6V4z',
  check: 'M4 10.5l4 4 8-9',
  x: 'M5 5l10 10M15 5 5 15',
  warning: 'M10 3 2 17h16L10 3zM10 8v4M10 14.5h0',
  doc: 'M5 2.5h7l3 3v12H5zM12 2.5v3h3M7.5 10h5M7.5 13h5',
  wand: 'M4 16 14 6m-2-2 2 2M15 2v2m2 1h-2m-3-3v0M16 9h2M9 3V1',
  lock: 'M5 9h10v8H5zM7 9V6a3 3 0 1 1 6 0v3',
}
</script>
<template>
  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
    <path :d="P[name] || P.doc" />
  </svg>
</template>
