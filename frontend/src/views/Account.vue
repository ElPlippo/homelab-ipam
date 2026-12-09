<script setup>
import { ref } from 'vue'
import { state, post, toast } from '../api.js'
const pw = ref({ old_password: '', new_password: '', repeat: '' }), err = ref('')
const setup = ref(null), code = ref(''), totpErr = ref('')
async function changePw() {
  err.value = ''
  if (pw.value.new_password !== pw.value.repeat) { err.value = 'Die Passwörter stimmen nicht überein'; return }
  try { await post('/auth/password', pw.value); toast('Passwort geändert'); pw.value = { old_password: '', new_password: '', repeat: '' } } catch (e) { err.value = e.message }
}
async function startTotp() { totpErr.value = ''; setup.value = await post('/auth/totp/setup') }
async function enable() {
  try { state.user = await post('/auth/totp/enable', { code: code.value }); setup.value = null; code.value = ''; toast('Zwei-Faktor-Anmeldung aktiv') } catch (e) { totpErr.value = e.message }
}
async function disable() {
  try { state.user = await post('/auth/totp/disable', { code: code.value }); code.value = ''; toast('Zwei-Faktor-Anmeldung deaktiviert') } catch (e) { totpErr.value = e.message }
}
</script>
<template>
  <div class="toolbar"><div><div class="title">Mein Konto</div><div class="subtitle">{{ state.user?.username }}</div></div></div>
  <div class="content" style="max-width:640px">
    <h2 style="margin-top:0">Passwort ändern</h2>
    <form class="group" style="padding:14px" @submit.prevent="changePw">
      <div class="stack">
        <input class="input" type="password" v-model="pw.old_password" placeholder="Aktuelles Passwort" autocomplete="current-password">
        <input class="input" type="password" v-model="pw.new_password" placeholder="Neues Passwort (mind. 8 Zeichen)" autocomplete="new-password">
        <input class="input" type="password" v-model="pw.repeat" placeholder="Neues Passwort wiederholen" autocomplete="new-password">
        <div v-if="err" class="error-box">{{ err }}</div>
        <div class="row"><span class="grow" /><button class="btn primary">Ändern</button></div>
      </div>
    </form>
    <h2>Zwei-Faktor-Anmeldung (TOTP)</h2>
    <div class="group" style="padding:14px">
      <template v-if="state.user?.totp_enabled">
        <p><span class="badge green">aktiv</span> Zum Deaktivieren einen aktuellen Code eingeben.</p>
        <div class="row"><input class="input mono" v-model="code" placeholder="123456" style="width:140px"><button class="btn danger" @click="disable">Deaktivieren</button></div>
      </template>
      <template v-else-if="setup">
        <p>QR-Code mit einer Authenticator-App scannen (z.B. Apple Passwörter, 1Password, Aegis) und den angezeigten Code bestätigen.</p>
        <div class="row" style="align-items:flex-start;gap:20px">
          <div v-html="setup.svg" style="width:180px;height:180px;background:#fff;border-radius:8px;padding:6px" />
          <div class="stack"><div class="small muted">Schlüssel zur manuellen Eingabe:</div><code style="word-break:break-all">{{ setup.secret }}</code>
            <input class="input mono" v-model="code" placeholder="123456" style="width:140px"><button class="btn primary" @click="enable">Aktivieren</button></div>
        </div>
      </template>
      <template v-else><p class="muted">Schützt dein Konto zusätzlich mit einem Einmal-Code.</p><button class="btn" @click="startTotp">Einrichten…</button></template>
      <div v-if="totpErr" class="error-box" style="margin-top:10px">{{ totpErr }}</div>
    </div>
  </div>
</template>
