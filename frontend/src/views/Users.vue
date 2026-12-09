<script setup>
import { ref, onMounted } from 'vue'
import Icon from '../components/Icon.vue'
import Sheet from '../components/Sheet.vue'
import Toggle from '../components/Toggle.vue'
import { get, post, put, del, toast, fmtDate, state } from '../api.js'
const users = ref([]), edit = ref(null), err = ref(''), busy = ref(false)
const roles = { admin: 'Administrator', editor: 'Bearbeiter', reader: 'Leser' }
async function load() { users.value = await get('/users') }
onMounted(load)
async function save() {
  err.value = ''; busy.value = true
  const b = { username: edit.value.username, display_name: edit.value.display_name || '', role: edit.value.role, active: edit.value.active,
    password: edit.value.password || null, reset_totp: !!edit.value.reset_totp }
  try { edit.value.id ? await put(`/users/${edit.value.id}`, b) : await post('/users', b); toast('Benutzer gespeichert', b.username); edit.value = null; load() }
  catch (e) { err.value = e.message } finally { busy.value = false }
}
async function remove() { try { await del(`/users/${edit.value.id}`); edit.value = null; load() } catch (e) { err.value = e.message } }
</script>
<template>
  <div class="toolbar">
    <div><div class="title">Benutzer</div><div class="subtitle">Zugriff auf das IPAM</div></div>
    <span class="grow" />
    <button class="btn primary" @click="edit = { username: '', display_name: '', role: 'editor', active: true, password: '' }; err = ''"><Icon name="plus" /> Neuer Benutzer</button>
  </div>
  <div class="content">
    <div class="table-wrap">
      <table class="list">
        <thead><tr><th>Benutzer</th><th>Name</th><th>Rolle</th><th>2FA</th><th>Status</th><th>Letzte Anmeldung</th></tr></thead>
        <tbody>
          <tr v-for="u in users" :key="u.id" class="click" @click="edit = { ...u, password: '' }; err = ''">
            <td class="mono"><b>{{ u.username }}</b></td><td>{{ u.display_name }}</td>
            <td><span class="badge" :class="u.role === 'admin' ? 'red' : u.role === 'editor' ? 'blue' : ''">{{ roles[u.role] }}</span></td>
            <td><span v-if="u.totp_enabled" class="badge green">aktiv</span></td>
            <td>{{ u.active ? 'aktiv' : 'gesperrt' }}</td><td class="small muted">{{ fmtDate(u.last_login) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="kv" style="margin-top:16px;max-width:620px">
      <div>Leser</div><div>darf alles ansehen</div>
      <div>Bearbeiter</div><div>darf Netze, Hosts, VLANs, Zonen, Records, Forwarder und Blocklisten pflegen</div>
      <div>Administrator</div><div>zusätzlich Benutzer, Server-Einstellungen, globale Auflösung und Backups</div>
    </div>
  </div>
  <Sheet v-if="edit" :title="edit.id ? 'Benutzer bearbeiten' : 'Neuer Benutzer'" :error="err" :busy="busy" @close="edit = null" @ok="save">
    <div class="grid2">
      <label class="field"><span>Benutzername</span><input class="input mono" v-model="edit.username" :disabled="!!edit.id" autofocus></label>
      <label class="field"><span>Anzeigename</span><input class="input" v-model="edit.display_name"></label>
      <label class="field"><span>Rolle</span><select class="input" v-model="edit.role"><option v-for="(v, k) in roles" :key="k" :value="k">{{ v }}</option></select></label>
      <label class="field"><span>{{ edit.id ? 'Neues Passwort (optional)' : 'Passwort' }}</span><input class="input" type="password" v-model="edit.password" autocomplete="new-password"></label>
    </div>
    <div class="group" style="margin-top:12px">
      <div class="group-row"><div class="label">Konto aktiv</div><Toggle v-model="edit.active" /></div>
      <div class="group-row" v-if="edit.totp_enabled"><div class="label">2FA zurücksetzen<small>z.B. bei verlorenem Gerät</small></div><Toggle v-model="edit.reset_totp" /></div>
    </div>
    <template #left><button v-if="edit.id && edit.id !== state.user.id" type="button" class="btn danger" @click="remove"><Icon name="trash" /> Löschen</button></template>
  </Sheet>
</template>
