<script setup>
import { computed, ref } from 'vue'
const props = defineProps({ series: Array, bucket: Number })
const W = 600, H = 150
const hover = ref(null)

// "Schoene" Skala: 1, 2, 5, 10, 20, 50 ...
const max = computed(() => {
  const m = Math.max(0, ...props.series.map(s => s.queries))
  if (m <= 4) return 4
  const p = 10 ** Math.floor(Math.log10(m))
  for (const f of [1, 2, 2.5, 5, 10]) if (f * p >= m) return f * p
  return 10 * p
})
const n = computed(() => Math.max(1, props.series.length))
const bw = computed(() => W / n.value)
const fmt = v => v.toLocaleString('de-DE')
const yTicks = computed(() => [max.value, max.value / 2, 0])

function lbl(t) {
  const d = new Date(t * 1000)
  return d.toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' })
}
const xTicks = computed(() => {
  const step = Math.max(1, Math.ceil(n.value / 8))
  return props.series.map((s, i) => ({ i, s })).filter(x => x.i % step === 0)
    .map(x => ({ key: x.s.t, text: lbl(x.s.t), left: ((x.i + 0.5) / n.value) * 100 }))
})
</script>
<template>
  <div class="bchart">
    <div class="bchart-y">
      <span v-for="(v, i) in yTicks" :key="i" :style="{ top: (i * 50) + '%' }">{{ fmt(v) }}</span>
    </div>
    <div class="bchart-plot" @mouseleave="hover = null">
      <svg class="chart" :viewBox="`0 0 ${W} ${H}`" preserveAspectRatio="none">
        <line x1="0" :x2="W" y1="0.5" y2="0.5" stroke-dasharray="3 3" vector-effect="non-scaling-stroke" />
        <line x1="0" :x2="W" :y1="H / 2" :y2="H / 2" stroke-dasharray="3 3" vector-effect="non-scaling-stroke" />
        <line x1="0" :x2="W" :y1="H" :y2="H" vector-effect="non-scaling-stroke" />
        <g v-for="(s, i) in series" :key="s.t" @mouseenter="hover = { s, i }">
          <rect :x="i * bw" y="0" :width="bw" :height="H" :class="{ hov: hover && hover.i === i }" class="bg" />
          <rect class="q" :x="i * bw + bw * 0.12" :y="H - (s.queries / max) * H" :width="bw * 0.76" :height="(s.queries / max) * H" />
          <rect class="b" :x="i * bw + bw * 0.12" :y="H - (s.blocked / max) * H" :width="bw * 0.76" :height="(s.blocked / max) * H" />
        </g>
      </svg>
      <div class="bchart-x">
        <span v-for="t in xTicks" :key="t.key" :style="{ left: t.left + '%' }">{{ t.text }}</span>
      </div>
      <div v-if="hover" class="badge bchart-tip">{{ lbl(hover.s.t) }}: {{ fmt(hover.s.queries) }} Anfragen, {{ fmt(hover.s.blocked) }} blockiert</div>
    </div>
  </div>
</template>
<style scoped>
.bchart { display: flex; gap: 8px; margin-top: 4px; padding-top: 8px; }
.bchart-y { position: relative; width: 40px; height: 160px; flex: none; }
.bchart-y span { position: absolute; right: 0; transform: translateY(-50%); font-size: 11px; color: var(--text-3); font-variant-numeric: tabular-nums; }
.bchart-plot { position: relative; flex: 1; min-width: 0; }
.bchart-x { position: relative; height: 18px; margin-top: 4px; }
.bchart-x span { position: absolute; transform: translateX(-50%); font-size: 11px; color: var(--text-3); font-variant-numeric: tabular-nums; white-space: nowrap; }
.bchart-tip { position: absolute; top: -26px; right: 0; }
.chart rect.bg { fill: transparent; }
.chart rect.bg.hov { fill: var(--line); }
</style>
