# Threat Sandbox engineering report

## The question behind a result

A URL review begins with a live page, while a file review may begin and end with a few bytes of text. The dashboard gives both reviews a similar layout. The important design choice is to keep their evidence distinct. A header grade describes one browser response. A PE prediction describes file structure. Only a guest report can describe activity inside the VM.

Consider a plain text note submitted in static mode. The server records the hash and searches for known command patterns. When none match, the API returns `BENIGN` with a fixed value of 85. That value comes from a rule in [app.py](../app.py). The dashboard labels this outcome **No pattern match** because the rule cannot estimate the probability that the note is safe.

## Request and evidence flow

The [review brief](../static/js/review.js) turns each result into three statements. For example, if a browser receives no HTTP response, a header score of zero could be mistaken for a deliberate omission by the website. The brief withholds that grade and explains that there was no response to assess. A failed file read or an empty set of recognized model features similarly produces an inconclusive classification unless a separate PE result supports a decision.

The JSON export is built from a short list of fields in the browser. A reviewer can compare file results by SHA-256 without sending command lines to a colleague. Web exports retain the hostname, so two different pages on one host cannot be distinguished by the exported name alone.

```mermaid
flowchart TD
    UI["Dashboard"] --> Gateway["Flask request checks"]
    Gateway -->|URL| Web["Validate host and address"]
    Web --> Browser["Chromium observations"]
    Web --> TLS["Certificate check"]
    Browser --> Page["Web report"]
    TLS --> Page
    Gateway -->|File| Hash["Hash and store upload"]
    Hash --> PE["Read file structure"]
    PE --> VM{"Guest log available?"}
    VM -->|Yes| Log["Parse guest events"]
    VM -->|No| Static["Evaluate static indicators"]
    Log --> File["File report and model source"]
    Static --> File
```

### Web observations

[The URL inspector](../url_scanner.py) checks the scheme, port, hostname and resolved addresses before navigation. It admits HTTP and HTTPS on ports 80, 443, 8000, 8080, 8443 and 8888. Chromium uses fixed public addresses for the target and its validated www counterpart. The scanner can also fetch public HTTPS images, scripts, stylesheets and fonts on port 443 without forwarding browser cookies or following asset redirects. Each external asset has a 4 MiB limit. The preview accepts at most 96 such requests and 24 MiB of asset bodies per scan. Some sites still depend on blocked resources.

The browser can display a page with a certificate error for diagnosis. A separate TLS connection checks the certificate against the hostname and trust store. A successful screenshot alone gives no information about certificate validity. The header score is calculated separately from HSTS, CSP, framing controls, content-type handling, referrer policy and permissions policy. Presence checks alone cannot establish how well a policy protects a particular page.

Each successful capture gets its own filename. When capture fails, the result has no screenshot URL. This prevents a different review's image from appearing as the current result.

### File observations

The server sanitizes the name, adds a random identifier, saves the upload and computes its SHA-256. A worker evaluates PE structure and, if enabled, asks the [VM controller](../sandbox_controller.py) for logs. A returned report can include an interruption notice if the guest stopped responding. Read the underlying log before attributing activity to the file.

With guest evidence, the text model scores extracted tokens. A high-scoring malicious PE prediction can override a non-malicious behavioral prediction. Without a usable log, a PE model result takes precedence over the command rules. Where only command matches are available, the text model can score those terms too. The `analysis_mode` and `classification.model_source` fields identify these different decisions.

## Evaluation and reproducibility

| Property | Static PE model | Behavioral text model |
| --- | --- | --- |
| Training input | EMBER2024 Win64 feature records | [dataset.csv](../dataset.csv) |
| Labeled examples | 520,000 benign and 520,000 malicious | 75 benign and 80 malicious |
| Representation | 1,022 numeric features in the [project vectorizer](../pe_features.py) | Word and character TF-IDF features |
| Estimator | LightGBM | 200-tree Random Forest |
| Evaluation split | 44 training shards and 8 later validation shards | Five stratified folds and a separate 25% split |
| Evaluation accuracy | 98.51% on 160,000 validation records | 81.29% mean across folds and 82.05% on 39 held-out examples |

**PE evaluation.** The values come from the metrics saved in `ember_model.pkl`. The validation run recorded ROC AUC 0.99866, precision 0.9873, recall 0.9828 and F1 0.9851. The same validation period informed early stopping. The [training script](../train_model.py) then fitted the distributed model on all 52 shards for 623 rounds. An independent test of that final fit would require fresh records. These numbers describe the project's Win64 experiment, separate from the published [EMBER2024 benchmark](https://arxiv.org/abs/2506.05074).

**Text evaluation.** Running the behavioral command in the [README](../README.md#tests-and-optional-training) reproduces five-fold mean precision 0.8933, recall 0.7250 and F1 0.7961. In the 39-row split, the classifier flagged 15 of 20 malicious examples and missed five. It also flagged two of 19 benign examples. Similar commands can appear in different folds. The CSV does not record collection dates, source systems or row-level authorship. New, independently labeled guest logs would be needed to estimate performance on other machines.

The two accuracy values answer different questions. Combining them into a single detection rate would obscure the difference between predicting from binary features and interpreting short sequences of text.

## Interface and operational limits

| Request or event | Result |
| --- | --- |
| `GET /` | Dashboard, token cookie and matching CSRF meta tag |
| `POST /api/analyze-url` | Synchronous web report, up to 20 requests per minute per client IP |
| `start_url_scan` or `analyze_url` | Socket.IO progress and results for the requesting connection, up to 15 scans per minute |
| `POST /upload-file` | Stored filename and digest for polling, up to 10 requests per minute |
| `GET /api/detonation-result/<identifier>` | File result by stored filename or SHA-256. Missing and expired keys also return `pending`. |
| `GET /uploads/<filename>` | Generated report or capture, up to 60 requests per minute |
| `GET /healthz` | Server readiness. This check does not run a model, browser or VM. |

Both POST routes require the token from the dashboard and the corresponding cookie. The frontend sends the token in `X-CSRF-Token`. Client identifiers and report names provide lookup keys, without user authentication. The result cache holds 200 keys, typically two per upload. Disk files have a separate lifetime.

The controller allows one VM job per server process. Keep one worker for the lab. It supports powered-off snapshots and snapshots with saved guest memory. A pre-existing saved session must match the configured snapshot's identity and memory file and be unmodified. The controller checks isolation before launch and after rollback and requires a process ID for the submitted filename before reporting a launch. If a guest stops during monitoring, the cause remains unconfirmed. An unsuccessful restore or failed configuration check after the run produces a warning. Verify the lab independently before reuse.

## Verification scope

[Automated tests](../tests/test_app.py) cover routing, request checks, model loading, PE feature dimensions, static upload reports, screenshot handling and simulated VM outcomes. They use temporary storage, mock external services and exercise the Windows PE path where available. They cannot verify a live guest's isolation or the quality of a production deployment.

See [sources and license notices](../THIRD_PARTY_NOTICES.md) for the dataset paper, external tools, ATT&CK references and bundled assets.
