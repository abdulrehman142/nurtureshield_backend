# NurtureShield

Standalone URL-only security analysis service shared by the NurtureShield
browser extension and the NurtureNet frontend.

## API

`POST /api/v1/nurtureshield/analyze` accepts:

```json
{"url": "https://example.com/path"}
```

The response echoes the submitted URL. The six response fields are `url`,
`prediction`, `risk_level`, `decision_source`, `malicious_probability`, and
`observed_characteristics`.

| Decision source | Verdict | Probability |
| --- | --- | --- |
| `trusted_host` | Legitimate, low. A configured host or its conventional www alias on a standard port passed the structural checks. | Null |
| `lookalike_host` | Malicious, high. The hostname has a matching visual skeleton, presents a reference domain before the actual destination, or embeds such a hostname in a redirect. | Actual model score on the outer URL. It can be below 0.50. |
| `model` | The model score determines the verdict and risk level. Structural observations can accompany either verdict. | Actual model score on the outer URL |

The endpoint validates allowed origins from `NURTURESHIELD_ALLOWED_ORIGINS`.
Chrome extension origins must also be listed in
`NURTURESHIELD_EXTENSION_IDS`. Server-to-server callers may use the optional
`NURTURESHIELD_INTERNAL_API_KEY`. Analysis requests are limited by the
configurable in-memory `NURTURESHIELD_RATE_LIMIT_REQUESTS` and
`NURTURESHIELD_RATE_LIMIT_WINDOW_SECONDS` settings, and request bodies are
limited by `NURTURESHIELD_MAX_REQUEST_BODY_BYTES` (default 1 MiB of JSON, HTTP 413 on overflow). There is no separate URL character limit. The limiter is scoped to a
running process and is application-level abuse protection, not volumetric DDoS
protection; Render or another edge provider should provide that layer.

Responses include a generated `X-Request-ID` and conservative JSON API headers.
Request IDs may be used for server-side correlation, but submitted URLs and
authentication secrets are not logged.

## Inference contract

The service loads the fixed
[`hist_gradient_boosting.joblib`](models/hist_gradient_boosting.joblib) artifact
and validates it against
[`final_model_config.json`](models/final_model_config.json) before use.

- Model: `HistGradientBoostingClassifier`
- Features: exactly 31
- Schema: `nurtureshield-corrected-v1`
- Threshold: `0.50`. Lower scores are legitimate / low. Malicious scores are moderate from 0.50, elevated from 0.65, and high from 0.80.
- Legitimate class: `0`
- Malicious class: `1`
- `uses_https`: not present

The model receives the full path, query (including tracking parameters), and
fragment. Equivalent Unicode and Punycode DNS hosts use the same Unicode host
spelling for inference. The feature extractor then removes one leading HTTP(S)
scheme as in training. The JSON response preserves the original spelling.

## Offline policy and maintenance

- Edit `nurtureshield/data/brand_domains.txt` to add registrable comparison domains. Host trust is a separate exact list in the model configuration. Subdomains of reference brands still go through analysis.
- Registrable domains use the pinned tldextract package's bundled Public Suffix List, including private suffixes. Unknown suffixes use the prevailing one-label wildcard. Update the dependency to refresh the snapshot. Disk caching and network updates are disabled.
- The versioned ICU 78.3 table contains the per-code-point outputs of `uspoof_getSkeletonUTF8` that consist solely of ASCII letters, digits or hyphens, omitting identity mappings. The Unicode license accompanies the data. This subset targets ASCII brand spellings. IDNA decoding, case folding, and canonical decomposition precede comparison. Automatic visual matching requires a reference label of five or more characters. One-edit typos (including transpositions) require six and contribute a warning.
- Deceptive subdomain placement, unusual digit patterns, credential-related terms, user information, and external destinations can supply additional evidence. A single sensitive word, an IDN, a long path or a typo alone has no automatic malicious rule. Stronger evidence can override a trusted hostname. The original model can independently score a benign URL above threshold.
- Recognized redirect parameters, including `next`, `url`, `target` and `redirect_uri`, accept absolute HTTP(S) and scheme-relative destinations. The parser checks query strings and fragment parameters up to three embedded levels. It continues past ordinary destinations to find decisive evidence later in the input. Redirect parameters are interpreted locally. Custom encodings, JavaScript, page contents and live destinations are outside this analysis.
- The checked-in extension and NurtureNet UI each have an 8,192-character input limit. Both can carry numeric model scores. NurtureNet's response type and both clients' presentation should distinguish model scores from policy verdicts. The Next.js proxy forwards the response body.

Endpoint regressions exercise the serialized model and check expected decisions.
They do not estimate real-world accuracy. For example, the benign Python
`docs.python.org/3/library/urllib.parse.html` documentation path receives a
malicious model verdict (0.802). Ownership of a lookalike domain and intent
cannot be established from its spelling.

## Development

See [README.md](README.md) for standalone setup, client configuration,
and test commands.
