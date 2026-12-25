# Field Observations

Real-world production detection logs captured by `artex-guard` and companion defenses, recorded with chronological breakdowns and honest attribution notes.

> **한국어 요약**: 운영 환경에서 `artex-guard`가 실제 인터넷 스캐너 트래픽을 탐지·차단한 실측 기록입니다. 특정 프레임워크 귀속(attribution)을 과장하지 않고, 어떤 방어 계층이 어떤 요청을 잡았는지 객관적으로 정리합니다.

---

## 2026-12-26 — Automated PHP/WordPress Recon Sweep (404 Burst + Decoy Traps)

![Live artex-guard detection log (2026-12-26)](assets/live-detection-2026-12-26.png)

### Chronological Timeline

Events appear newest-first in the UI audit log; below is the chronological sequence (bottom-to-top from the screenshot):

| Timestamp (KST) | Event Badge | Source IP | Target Path | Triggered Layer |
|---|---|---|---|---|
| `2026-12-26 00:55:43` | `ARTEX 스캔 차단` | `20.122.60.67` | `/worksec.php` | Sliding-window 404 burst auto-block (`record_probe_hit`) |
| `2026-12-26 00:55:46` | `ARTEX 정찰 탐지` | `20.122.60.67` | `/wp-admin.php` | Decoy prefix trap (`DEFAULT_DECOY_PREFIXES`: `"/wp-admin"`) |
| `2026-12-26 00:55:49` | `ARTEX 정찰 탐지` | `20.122.60.67` | `/wp-login.php` | Decoy exact-path trap (`DEFAULT_DECOY_PATHS`: `"/wp-login.php"`) |

*(All entries logged `by artex-guard`.)*

### What This Validates

- **Behavioral catch on an unlisted path**: `/worksec.php` is **not** in `DEFAULT_DECOY_PATHS` or `DEFAULT_DECOY_PREFIXES`, yet it was automatically caught and blocked by the sliding-window 404/probe burst detector (`record_probe_hit`).
- **Prefix trap coverage**: At `+3s`, `/wp-admin.php` matched the `"/wp-admin"` entry in `DEFAULT_DECOY_PREFIXES` (intentionally defined without a trailing slash so non-directory variants are caught).
- **Exact decoy trap coverage**: At `+6s`, `/wp-login.php` matched `"/wp-login.php"` in `DEFAULT_DECOY_PATHS`.
- **Automated cadence**: All three triggers fired at a uniform 3-second interval from a single source IP (`20.122.60.67`), illustrating how layered behavioral + static decoy rules complement each other during live automated recon sweeps.

### Attribution Note

Requests targeting `/worksec.php`, `/wp-admin.php`, and `/wp-login.php` at a 3-second cadence are consistent with **routine internet-facing automated PHP webshell / WordPress scanner traffic**. They do **not**, by themselves, establish confirmed `BaaRai/ARTEX` attribution — no ARTEX exploit markers, NemesIIS headers, or multi-family indicators were captured in this screenshot alone.

For deeper attribution against raw access logs, run the multi-family triage CLI:

```bash
python -m python.artex_log_hunter /var/log/nginx/access.log
```
