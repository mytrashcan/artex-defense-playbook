# Field Observations

Real-world production detection logs captured by `artex-guard` and companion defenses, recorded with chronological breakdowns and honest attribution notes.

> **한국어 요약**: 운영 환경에서 `artex-guard`가 실제 인터넷 스캐너 트래픽을 탐지·차단한 실측 기록입니다. 특정 프레임워크 귀속(attribution)을 과장하지 않고, 어떤 방어 계층이 어떤 요청을 잡았는지 객관적으로 정리합니다.

---

## 2026-12-26 (00:55 KST) — Automated PHP/WordPress Recon Sweep (404 Burst + Decoy Traps)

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

---

## 2026-12-26 (07:44–08:03 KST) — Two-Wave Secret & CVE Recon Sweep (19 Decoy Hits)

![Live artex-guard secret & CVE recon detection log (2026-12-26)](assets/live-detection-2026-12-26-secret-sweep.png)

All 19 entries originated from a single source IP (`93.123.109.166`) with event badge `ARTEX 정찰 탐지` (`by artex-guard`). Events appear newest-first in the UI audit log; below is the chronological summary (bottom-to-top from the screenshot):

### Wave Summary

| Wave | Window (KST) | Hits | Timestamp | Target Path | Triggered Rule |
|---|---|---:|---|---|---|
| Wave 1 — WP plugin version fingerprinting | `07:44:17` | 3 | `07:44:17` | `/wp-content/plugins/litespeed-cache/readme.txt` | `DEFAULT_DECOY_PREFIXES` (`"/wp-content/"`) |
| | | | `07:44:17` | `/wp-content/plugins/backwpup/readme.txt` | `DEFAULT_DECOY_PREFIXES` (`"/wp-content/"`) |
| | | | `07:44:17` | `/wp-content/plugins/elementskit-lite/readme.txt` | `DEFAULT_DECOY_PREFIXES` (`"/wp-content/"`) |
| Wave 2 — Secret, config & backup hunting *(+19 min pause)* | `08:03:24–08:03:27` | 16 | `08:03:24` | `/actuator/env` | `DEFAULT_DECOY_PATHS` |
| | | | `08:03:25` | `/.env` | `DEFAULT_DECOY_PATHS` |
| | | | `08:03:25` | `/.env.local` | `DEFAULT_DECOY_PREFIXES` (`"/.env"`) |
| | | | `08:03:25` | `/.env.production` | `DEFAULT_DECOY_PREFIXES` (`"/.env"`) |
| | | | `08:03:25` | `/config.json` | `DEFAULT_DECOY_PATHS` |
| | | | `08:03:25` | `/wp-content/debug.log` | `DEFAULT_DECOY_PREFIXES` (`"/wp-content/"`) |
| | | | `08:03:25` | `/.git/config` | `DEFAULT_DECOY_PATHS` |
| | | | `08:03:25` | `/.env.bak` | `DEFAULT_DECOY_PREFIXES` (`"/.env"`) |
| | | | `08:03:25` | `/.env.old` | `DEFAULT_DECOY_PREFIXES` (`"/.env"`) |
| | | | `08:03:25` | `/phpinfo.php` | `DEFAULT_DECOY_PATHS` |
| | | | `08:03:26` | `/wp-content/uploads/GreenShift/settings_backup.json` | `DEFAULT_DECOY_PREFIXES` (`"/wp-content/"`, case-insensitive) |
| | | | `08:03:26` | `/wp-content/uploads/greenshift/settings_backup.json` | `DEFAULT_DECOY_PREFIXES` (`"/wp-content/"`) |
| | | | `08:03:26` | `/.env.prod` | `DEFAULT_DECOY_PREFIXES` (`"/.env"`) |
| | | | `08:03:26` | `/backup.sql` | `DEFAULT_DECOY_PATHS` |
| | | | `08:03:26` | `/.git/config.bak` | `DEFAULT_DECOY_PREFIXES` (`"/.git/"`) |
| | | | `08:03:27` | `/.aws/credentials` | `DEFAULT_DECOY_PATHS` |

### What This Validates

- **Exact secret/config decoy coverage**: All 7 core high-value decoy paths (`/actuator/env`, `/.env`, `/config.json`, `/.git/config`, `/phpinfo.php`, `/backup.sql`, `/.aws/credentials`) were hit and matched directly, aligning with Phase 1 of [THREAT_MODEL.md](THREAT_MODEL.md).
- **Variant & case-insensitive prefix coverage**: Prefix rules caught every variant without per-filename enumeration — `"/.env"` caught `.env.{local,production,bak,old,prod}`, `"/.git/"` caught `/.git/config.bak`, and `"/wp-content/"` caught plugin `readme.txt` probes, `debug.log`, and both mixed-case `GreenShift` and lowercase `greenshift` backup JSON paths.
- **Operational log-hygiene insight**: After the first wave at `07:44:17`, the same IP issued 16 more decoy hits inside ~3 seconds (`08:03:24–08:03:27`). Deduplicating `block_ip` audit entries for already-blocked IPs — as `ArtexGuard.block_ip()` does — prevents a noisy scanner from evicting earlier security events from a bounded audit log (`max_audit_logs`).

### Attribution Note

This two-wave pattern — WordPress plugin `readme.txt` version fingerprinting followed by `.env`/`.git`/`.aws`/Actuator/backup exposure checks — is consistent with **automated CVE and secret-exposure scanners** (e.g., Nuclei-style template sweeps). It does **not**, by itself, establish confirmed `BaaRai/ARTEX` attribution without multi-family correlation from raw access logs via `python -m python.artex_log_hunter`.
