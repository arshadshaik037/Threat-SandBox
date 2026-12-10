# Third-Party Software, Assets, and References

This project builds on open-source packages, runtime tools, and public cybersecurity standards. All original third-party licenses and copyright notices remain intact.

## 1. Bundled Client Assets
- **Socket.IO Client (`static/js/socket.io.min.js`)** — v4.0.1, copyright (c) 2014–2021 Guillermo Rauch, MIT License.

## 2. Python Dependencies (`requirements.txt`)
- **Flask** & **Werkzeug** (Pallets Projects) — BSD-3-Clause License (HTTP routing, templating, `secure_filename`).
- **Flask-SocketIO** (Miguel Grinberg) — MIT License (WebSocket event streaming).
- **Playwright for Python** (Microsoft) — Apache-2.0 License (headless Chromium automation).
- **scikit-learn**, **lightgbm**, **pefile**, **pandas**, **joblib**, **numpy** — BSD-3-Clause / MIT Licenses (EMBER2024 LightGBM PE classifier, PE header/section/import parsing, TF-IDF + Random Forest behavioral model training/serialization).
- **python-dotenv** — BSD-3-Clause License (`.env` environment configuration).

## 3. Datasets & External Runtimes
- **EMBER2024 (`Win64_train.zip`)** — Benchmark Windows PE malware classification dataset (52 weekly shards, 1,040,000 labeled Win64 samples) used to train `ember_model.pkl`.
- **Oracle VM VirtualBox** (`VBoxManage`) — Hypervisor automation for snapshot-restored Windows guest execution.
- **Google Fonts** (`Inter`, `JetBrains Mono`) — Loaded via stylesheet reference in `templates/index.html`.

## 4. Security Taxonomies & Standards Referenced
- **MITRE ATT&CK** — Technique identifiers (such as `T1003`, `T1047`, `T1053`, `T1059`, `T1105`, `T1218`, `T1490`, `T1529`, `T1547`, `T1562`) used to label behavioral indicators and static command heuristics.
- **RFC 1918 / RFC 3927 / RFC 6598 / RFC 6585** — IP address allocation blocks and HTTP `429 Too Many Requests` semantics.
