<script setup>
import { ref } from 'vue'
import Sheet from './Sheet.vue'
import { post, put, toast } from '../api.js'
const props = defineProps({ block: Object, preset: Object })
const emit = defineEmits(['close', 'saved'])
const b = ref({ cidr: props.block?.cidr || props.preset?.cidr || '', name: props.block?.name || '', description: props.block?.description || '' })
const error = ref(''), busy = ref(false)
async function save() {
  error.value = ''; busy.value = true
  try {
    const r = props.block ? await put(`/blocks/${props.block.id}`, b.value) : await post('/blocks', b.value)
    toast(props.block ? 'Block gespeichert' : 'Block angelegt', r.cidr)
    emit('saved', r)
  } catch (e) { error.value = e.message } finally { busy.value = false }
}
</script>
<template>
  <Sheet :title="block ? 'Block bearbeiten' : 'Neuer IP-Block'" :error="error" :busy="busy" @close="emit('close')" @ok="save">
    <div class="stack">
      <label class="field"><span>Block (CIDR)</span><input class="input mono" v-model="b.cidr" placeholder="10.0.0.0/8" autofocus></label>
      <label class="field"><span>Name</span><input class="input" v-model="b.name" placeholder="z.B. Homelab"></label>
      <label class="field"><span>Beschreibung</span><textarea class="input" v-model="b.description" rows="2" /></label>
      <div class="hint">Vorhandene Blöcke und Netze innerhalb des neuen Blocks werden automatisch eingeordnet.</div>
    </div>
  </Sheet>
</template>
