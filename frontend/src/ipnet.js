// CIDR-Rechnung fuer IPv4 und IPv6 mit BigInt (fuer Block- und Netzkarten)

function v4ToBig(s) { return s.split('.').reduce((a, p) => (a << 8n) + BigInt(+p), 0n) }
function v6ToBig(s) {
  const [h, t] = s.split('::')
  const hp = h ? h.split(':') : [], tp = t !== undefined && t ? t.split(':') : []
  const parts = t !== undefined ? [...hp, ...Array(8 - hp.length - tp.length).fill('0'), ...tp] : hp
  return parts.reduce((a, p) => (a << 16n) + BigInt(parseInt(p || '0', 16)), 0n)
}

export function parseCidr(cidr) {
  const [addr, l] = cidr.split('/')
  const fam = addr.includes(':') ? 6 : 4
  const bits = fam === 4 ? 32 : 128
  const len = l === undefined ? bits : +l
  return { fam, bits, len, base: fam === 4 ? v4ToBig(addr) : v6ToBig(addr), size: 1n << BigInt(bits - len) }
}

export function fmtAddr(n, fam) {
  if (fam === 4) return [24n, 16n, 8n, 0n].map(s => Number((n >> s) & 255n)).join('.')
  const g = []
  for (let i = 7; i >= 0; i--) g.push(Number((n >> BigInt(i * 16)) & 0xffffn).toString(16))
  // laengste Null-Folge (>=2) zu '::' kuerzen
  let best = -1, bestLen = 0
  for (let i = 0; i < 8;) {
    if (g[i] !== '0') { i++; continue }
    let j = i; while (j < 8 && g[j] === '0') j++
    if (j - i > bestLen && j - i >= 2) { best = i; bestLen = j - i }
    i = j
  }
  if (best < 0) return g.join(':')
  return g.slice(0, best).join(':') + '::' + g.slice(best + bestLen).join(':')
}

export const splitCidr = (cidr) => { const i = cidr.lastIndexOf('/'); return i < 0 ? [cidr, ''] : [cidr.slice(0, i), cidr.slice(i)] }

// Unterteilt einen Block in gleich grosse Zellen und ordnet die Kinder zu.
// Ergebnis: { cellLen, cols, cells: [{ cidr, label, state: 'net'|'block'|'partial'|'free', child, children, share }] }
export function blockMap(block, children, maxCells = 256) {
  const b = parseCidr(block.cidr)
  const kids = children.map(c => ({ node: c, p: parseCidr(c.cidr) })).filter(k => k.p.fam === b.fam)
  const deepest = kids.length ? Math.max(...kids.map(k => k.p.len)) : b.len + 8
  const maxK = Math.log2(maxCells)
  const k = Math.max(0, Math.min(maxK, deepest - b.len, b.bits - b.len))
  const cellLen = b.len + k, n = 1 << k, cellSize = 1n << BigInt(b.bits - cellLen)
  // Stelle, die sich zwischen den Zellen aendert (fuer kurze Beschriftung)
  const labelOf = (start, i) => {
    if (b.fam === 4) {
      const oct = Math.min(3, Math.floor(Math.max(0, cellLen - 1) / 8))
      return String(Number((start >> BigInt(24 - oct * 8)) & 255n))
    }
    return i.toString(16)   // IPv6: Index der Zelle (hex) innerhalb des Blocks
  }
  const cells = []
  for (let i = 0; i < n; i++) {
    const s = b.base + BigInt(i) * cellSize, e = s + cellSize
    const over = kids.filter(c => c.p.base < e && c.p.base + c.p.size > s)
    const cover = over.find(c => c.p.base <= s && c.p.base + c.p.size >= e)
    let state = 'free', share = 0
    if (cover) state = cover.node.kind === 'block' ? 'block' : 'net'
    else if (over.length) {
      state = 'partial'
      const used = over.reduce((a, c) => a + c.p.size, 0n)
      share = Number((used * 1000n) / cellSize) / 1000
    }
    cells.push({ cidr: fmtAddr(s, b.fam) + '/' + cellLen, label: labelOf(s, i), state, share,
      child: cover?.node || (over.length === 1 ? over[0].node : null), children: over.map(o => o.node) })
  }
  return { cellLen, cols: Math.min(16, n), cells }
}

// Anzahl Adressen eines Bereichs start..end (inklusive), als Number (fuer Anzeige)
export function rangeSize(start, end) {
  try {
    const a = start.includes(':') ? v6ToBig(start) : v4ToBig(start)
    const b = end.includes(':') ? v6ToBig(end) : v4ToBig(end)
    return b >= a ? Number(b - a + 1n) : 0
  } catch { return 0 }
}
