<script setup>
import { ref, onMounted } from 'vue'
import Sheet from './Sheet.vue'
import Toggle from './Toggle.vue'
import { get, post, put, toast } from '../api.js'
const props = defineProps({ zone: Object })
const emit = defineEmits(['close', 'saved'])
const z = ref(props.zone ? { ...props.zone } : { name: '', type: 'primary', description: '', ttl: 3600, refresh: 3600, retry: 900, expire: 1209600,
  minimum: 300, allow_ddns: true, forwarder_ids: [], forward_policy: 'only', dnssec_validate: false })
const fwds = ref([]), err = ref(''), busy = ref(false)
onMounted(async () => { fwds.value = await get('/dns/forwarders') })
function toggleFwd(id) {
  const i = z.value.forwarder_ids.indexOf(id)
  i >= 0 ? z.value.forwarder_ids.splice(i, 1) : z.value.forwarder_ids.push(id)
}
async function save() {
  err.value = ''; busy.value = true
  try {
    const r = props.zone ? await put(`/dns/zones/${props.zone.id}`, z.value) : await post('/dns/zones', z.value)
    toast(props.zone ? 'Zone gespeichert' : 'Zone angelegt', r.name); emit('saved', r)
  } catch (e) { err.value = e.message } finally { busy.value = false }
}
</script>
<template>
  <Sheet :title="zone ? `Zone ${zone.name}` : 'Neue DNS-Zone'" :error="err" :busy="busy" @close="emit('close')" @ok="save">
    <div class="stack">
      <div class="segmented" v-if="!zone">
        <button type="button" :class="{ on: z.type === 'primary' }" @click="z.type = 'primary'">Eigene Zone (Primary)</button>
        <button type="button" :class="{ on: z.type === 'forward' }" @click="z.type = 'forward'">Bedingter Forwarder</button>
      </div>
      <label class="field"><span>Zonenname</span><input class="input mono" v-model="z.name" :disabled="!!zone" autofocus
        :placeholder="z.type === 'primary' ? 'z.B. home.arpa, lab.example.de oder 10.in-addr.arpa' : 'z.B. fritz.box'"></label>
      <div class="hint" v-if="z.type === 'primary'">Bei Subzonen einer öffentlichen Domain (z.B. lab.example.de) bleibt der Rest der Domain öffentlich auflösbar.</div>
      <label class="field"><span>Beschreibung</span><input class="input" v-model="z.description"></label>
      <template v-if="z.type === 'primary'">
        <div class="group">
          <div class="group-row"><div class="label">Dynamische Updates von Kea (DDNS)<small>erlaubt Kea, Einträge für DHCP-Clients zu schreiben</small></div><Toggle v-model="z.allow_ddns" /></div>
        </div>
        <div class="grid3">
          <label class="field"><span>Standard-TTL</span><input class="input" type="number" v-model.number="z.ttl"></label>
          <label class="field"><span>Negativ-TTL</span><input class="input" type="number" v-model.number="z.minimum"></label>
          <label class="field"><span>Refresh</span><input class="input" type="number" v-model.number="z.refresh"></label>
          <label class="field"><span>Retry</span><input class="input" type="number" v-model.number="z.retry"></label>
          <label class="field"><span>Expire</span><input class="input" type="number" v-model.number="z.expire"></label>
        </div>
      </template>
      <template v-else>
        <div class="field"><span class="small muted" style="font-weight:500">Forwarder</span>
          <div class="group">
            <label v-for="f in fwds" :key="f.id" class="group-row check"><input type="checkbox" :checked="z.forwarder_ids.includes(f.id)" @change="toggleFwd(f.id)">
              <div class="label">{{ f.name }}<small>{{ f.protocol.toUpperCase() }} · {{ f.servers.join(', ') }}</small></div></label>
            <div v-if="!fwds.length" class="group-row muted">Noch keine Forwarder angelegt (DNS › Auflösung &amp; Forwarder).</div>
          </div>
        </div>
        <div class="grid2">
          <label class="field"><span>Modus</span><select class="input" v-model="z.forward_policy"><option value="only">nur Forwarder (only)</option><option value="first">Forwarder, dann iterativ (first)</option></select></label>
          <div class="group" style="align-self:end"><div class="group-row"><div class="label">DNSSEC validieren</div><Toggle v-model="z.dnssec_validate" /></div></div>
        </div>
        <div class="hint">Interne Namensräume wie fritz.box sind nicht signiert und werden deshalb standardmäßig von der DNSSEC-Validierung ausgenommen.</div>
      </template>
    </div>
  </Sheet>
</template>
