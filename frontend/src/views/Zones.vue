<script setup>
import { ref, onMounted, computed } from 'vue'
import { useRouter } from 'vue-router'
import Icon from '../components/Icon.vue'
import ZoneSheet from '../components/ZoneSheet.vue'
import { get, can } from '../api.js'
const router = useRouter()
const zones = ref([]), seg = ref('forward'), sheet = ref(false), loading = ref(true)
async function load() { try { zones.value = await get('/dns/zones') } finally { loading.value = false } }
onMounted(load)
const list = computed(() => zones.value.filter(z => seg.value === 'cond' ? z.type === 'forward' : z.type === 'primary' && (seg.value === 'reverse') === z.reverse))
function saved(r) {
  const isNew = sheet.value === true
  sheet.value = false
  load()
  if (isNew && r.type === 'primary') router.push('/dns/zones/' + r.id)
}
function open(z) { if (z.type === 'primary') router.push('/dns/zones/' + z.id); else sheet.value = z }
</script>
<template>
  <div class="toolbar">
    <div><div class="title">DNS-Zonen</div><div class="subtitle">Interne Zonen und bedingte Weiterleitungen</div></div>
    <span class="grow" />
    <div class="segmented">
      <button :class="{ on: seg === 'forward' }" @click="seg = 'forward'">Forward</button>
      <button :class="{ on: seg === 'reverse' }" @click="seg = 'reverse'">Reverse</button>
      <button :class="{ on: seg === 'cond' }" @click="seg = 'cond'">Bedingte Forwarder</button>
    </div>
    <button v-if="can.edit()" class="btn primary" @click="sheet = true"><Icon name="plus" /> Neue Zone</button>
  </div>
  <div class="content">
    <div class="table-wrap">
      <table class="list">
        <thead><tr><th>Zone</th><th v-if="seg !== 'cond'">Serial</th><th v-if="seg !== 'cond'">Hosts</th><th v-if="seg !== 'cond'">Records</th>
          <th v-if="seg === 'forward'">Netze</th><th v-if="seg !== 'cond'">DDNS</th><th v-if="seg === 'cond'">Forwarder</th><th v-if="seg === 'cond'">Modus</th><th>Beschreibung</th></tr></thead>
        <tbody>
          <tr v-for="z in list" :key="z.id" class="click" @click="open(z)">
            <td class="mono"><b>{{ z.name }}</b></td>
            <template v-if="seg !== 'cond'">
              <td class="mono muted">{{ z.serial ?? '–' }}</td><td>{{ z.hosts }}</td><td>{{ z.records }}</td>
              <td v-if="seg === 'forward'" class="mono small">{{ z.networks.join(', ') }}</td>
              <td><span v-if="z.allow_ddns" class="badge green">erlaubt</span></td>
            </template>
            <template v-else><td>{{ z.forwarder_ids.length }}</td><td>{{ z.forward_policy }}</td></template>
            <td class="muted">{{ z.description }}</td>
          </tr>
          <tr v-if="!list.length && !loading"><td colspan="8" class="empty"><Icon name="globe" /><div>Keine Zonen in dieser Ansicht.</div></td></tr>
        </tbody>
      </table>
    </div>
  </div>
  <ZoneSheet v-if="sheet" :zone="sheet === true ? null : sheet" @close="sheet = false" @saved="saved" />
</template>
