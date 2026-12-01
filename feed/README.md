# Cyber-Threat.net Alert Tracker feed

A machine-readable copy of the [Cyber-Threat.net Alert Tracker](https://cyber-threat.net/alert-tracker/): the flaws and attacks we think security teams should act on now. There is one row per Alert, in three formats:

| File | Format | Use it for |
|---|---|---|
| `alert-tracker.json` | JSON, with feed metadata | scripts, dashboards, patch tracking |
| `alert-tracker.csv` | CSV, UTF-8, one row per Alert | spreadsheets, SIEM lookup tables |
| `alert-tracker.stix.json` | STIX 2.1 bundle | threat intelligence platforms (OpenCTI, MISP and others) |

The files are rebuilt from live sources up to four times a day (05:20, 11:20, 17:20 and 23:20 UTC) and published on the `alert-tracker-data` branch of this repository. A commit is made when the rows change, and also when only `last_checked` moves after a successful check with unchanged rows. CSV and STIX stay the same when the rows do not change. The JSON schema is [`alert-tracker.schema.json`](alert-tracker.schema.json).

Licence: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Please credit "Cyber-Threat.net Alert Tracker" with a link to https://cyber-threat.net/alert-tracker/. See [LICENSE.md](LICENSE.md).

## Where the data comes from

Every value is read from a live source when the feed is built. Nothing is filled in by hand.

* **Alerts**: each published post in the Alert category on cyber-threat.net, with the tracker fields our editors keep on it (CVEs, vendor and product, severity, status, last updated), read through the WordPress REST API.
* **Severity**: the label shown in the tracker table on https://cyber-threat.net/alert-tracker/.
* **KEV**: the current [CISA Known Exploited Vulnerabilities catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). KEV dates in the feed always come from the catalogue, not from the article.
* **Hunt packs**: the packs in this repository that link to the Alert or cover one of its CVEs.

If we have no source for a value, the field is left blank: an empty string in CSV and JSON text fields, `null` for unknown JSON values and `[]` for empty lists. Blank means "not recorded", not "no".

## Fields

| Field | JSON type | Meaning |
|---|---|---|
| `id` | string | Stable row id, `ctnet-alert-<post id>` |
| `alert_post_id` | integer | WordPress post id of the Alert |
| `title` | string | Alert headline |
| `alert_url` | string | The Alert article, which carries the sources |
| `published_date` | date | Date the Alert was published (UTC) |
| `last_updated` | date or blank | Date our editors last updated the tracker row |
| `post_modified` | timestamp | Last time the article was edited (UTC) |
| `cve_ids` | list of CVE ids | CVEs covered by the Alert; empty for incidents with no CVE |
| `vendor_product` | string | Vendor, product and, where the editors recorded them, affected or fixed versions, as written on the tracker |
| `kev_vendor`, `kev_product` | lists | Vendor and product names as CISA records them for the KEV listed CVEs |
| `severity` | `Critical`, `High`, `Medium`, `Low`, `Unrated` or blank | Severity label shown on the tracker |
| `severity_note` | string | The scoring behind the label, for example CVSS version and score, and who scored it |
| `status` | string | Patch and exploitation status as written on the tracker |
| `exploited` | `true`, `false` or `null` | See the rule below |
| `exploited_sources` | list | `cisa_kev` if any CVE is in KEV; `alert_status` if the tracker status says it is exploited |
| `in_kev` | boolean | At least one of the Alert's CVEs is in the KEV catalogue |
| `kev` | list | One entry per CVE: `cve`, `in_kev`, `date_added`, `due_date`, `ransomware_use`, `vendor`, `product` (all `null` when the CVE is not in KEV) |
| `kev_date_added` | date or blank | Earliest KEV date added among the Alert's CVEs |
| `kev_due_date` | date or blank | Earliest CISA due date among the Alert's CVEs |
| `kev_ransomware_use` | `Known`, `Unknown` or blank | `Known` if CISA marks any of the CVEs as used in ransomware campaigns |
| `kev_catalogue_version` | string | KEV catalogue version the row was checked against |
| `affected_versions`, `fixed_versions` | string | Structured version fields. Blank for now: versions are written inside `vendor_product` and `status` |
| `hunt_packs` | list | Hunt Lab packs for this Alert: `name`, `url`, and `match` (`link` when the pack links to the Alert, `cve` when it covers one of its CVEs) |

In the CSV, lists are joined with `; `, `exploited` is `yes`, `no` or blank, `in_kev` is `yes` or `no`, `kev_cves` lists the KEV listed CVEs and `hunt_pack_urls` lists the pack links. The per CVE `kev` detail is only in the JSON and STIX files.

The JSON file also carries `licence`, `attribution`, `generated_at` (UTC time the row data last changed), `last_checked` (UTC time of the last successful build from live sources, even if the rows did not change), `data_sha256` (a hash of the rows, which only changes when the data does), `row_count` and `sources`, including the KEV catalogue version used. Consumers that only care about the rows can ignore a commit that changes `last_checked` alone.

### The exploited rule

* `true` when any of the Alert's CVEs is in the CISA KEV catalogue, or when the tracker status says the flaw is exploited (for example "Actively exploited", "Exploited in the wild", "Exploitation attempts observed" or "Active malware campaign").
* `false` when the tracker status says there is no known exploitation (for example "No exploitation reported" or "Not known to be exploited") and none of the CVEs is in KEV.
* `null` when the status says neither, for example "Patch available".

Who reported the exploitation (the vendor, CISA, a security firm or a government agency) is given in the Alert article.

## STIX 2.1 bundle

* One `identity` for Cyber-Threat.net and one `marking-definition` carrying the CC BY 4.0 statement, applied to every object.
* One `vulnerability` per CVE, with CVE and NVD references.
* One `report` per Alert. Its `object_refs` point to the Alert's vulnerabilities (or to the Cyber-Threat.net identity for Alerts with no CVE). Its `external_references` link to the Alert and its hunt packs, and its `labels` give the severity, `exploited` and `cisa-kev` where they apply.

Object ids are fixed for each Alert and CVE, so importing the bundle again updates objects rather than duplicating them.

## Building it yourself

```
python -m pip install pyyaml jsonschema stix2
python scripts/alert_tracker_feed.py --out feed-build
python scripts/tests/test_alert_tracker_feed.py
```

The build stops without writing anything if a source cannot be read, and refuses to publish files that fail the schema or consistency checks. It also writes `qa.json` for our editors, listing Alerts whose stored KEV state is out of date, rows without CVEs and rows without a last updated date. That file is not published.

Spotted a mistake? Open an issue in this repository or email editor@cyber-threat.net.
