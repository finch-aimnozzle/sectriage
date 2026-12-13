# SecTriage — Agen Triase Keamanan Jira (Codegeist 2026)

Forge app yang otomatis menriase issue Jira berlabel `security`:
klasifikasi severity CVSS-lite dengan alasan transparan, deteksi duplikat,
saran assignee, dan ringkasan risiko sebagai komentar terstruktur.
Manusia tetap memutuskan — agen hanya menyarankan.

- Kategori: Apps for Software Teams
- Bonus: Best Agents Rovo/Assignable + Best app with Atlassian MCP
- Konsep lengkap: `../CONCEPT.md`

## Struktur

- `src/classify.js` — mesin klasifikasi severity deterministik + alasan per poin
- `src/duplicates.js` — kemiripan teks + komponen untuk kandidat duplikat
- `src/assignee.js` — peta komponen→pemilik, fallback riwayat resolver
- `src/triage.js` — orkestrasi + render komentar triase
- `src/index.js` — handler Forge (trigger, panel resolver, Rovo action/MCP)
- `manifest.yml` — modul Forge (issuePanel, trigger, rovo:agent, rovo:action)
- `test/triage.test.js` — 10 unit test, jalan tanpa network: `npm test`

## Status 13 Des 2026

Scaffold lokal + mesin klasifikasi + test selesai (10/10 lolos).
Menunggu API token Atlassian masuk ke mesin ini lewat jalur aman untuk:
`forge login` → `forge site provision` → deploy → installation link →
video demo <5 menit → submit Devpost paling lambat 21 Des 2026 WIB
(deadline resmi 23 Des 2026 03:00 WIB).
