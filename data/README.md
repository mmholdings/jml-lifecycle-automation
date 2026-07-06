# Data — all synthetic, labeled as such

Everything here is generated. No real people, no real org. UPNs use `bayline.example`
— the `.example` TLD is reserved by RFC 2606 and can never resolve or collide with a
real company. Bayline Logistics is a fictional ~250-person Florida 3PL I use as the
common scenario across my whole portfolio, so the same identities flow through the
hybrid lab, this JML engine, role mining, certifications, and threat detection.

| File | What it is |
|---|---|
| `hr_feed_day0.csv` | Baseline HRIS extract: 250 active identities, 8 departments, full manager chains |
| `hr_feed_day1.csv` | Next-day extract: 6 joiners, 5 movers (incl. cross-department and IC-to-manager), 4 leavers (incl. a Systems Administrator — the scary one), 1 location-only change the engine must ignore |
| `mock_directory_state.json` | Offline-mode directory: every day-0 user provisioned per role-mapping.json in a mock Entra + Okta. Rebuild anytime with `python3 tools/build_mock_state.py` |

Feed columns: `employee_id, first_name, last_name, display_name, user_principal_name,
email, department, job_title, manager_id, location, employee_type, employment_status,
hire_date, termination_date`.

Deliberate imperfections, because clean data proves nothing: the CEO sits in the
Operations department (real HR extracts have exactly this kind of quirk), a handful of
UPNs carry collision suffixes (`lhall2@...`) from duplicate name generation, and ~10%
of rows are contractors — a population whose lifecycle real orgs routinely fumble.

The generator lives in my `hybrid-identity-lab` repo (`tools/` there) with a fixed
seed, so every dataset in the portfolio reproduces byte-for-byte.
