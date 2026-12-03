# Writing plugins

TEMS has two plugin types:

- **Collectors** turn a source of activity (OS counters, a sensor bus, a log file, a
  packet capture summary, a replay file) into `Sample` objects.
- **Detectors** learn a baseline from samples and score new samples for anomalies.

The explainer, policy, operator UI, executor and audit log work with any plugin, with
no changes needed.

## Collector plugins

Subclass `BaseCollector`, implement `collect()`, and register the class:

```python title="plugins/radio_collector.py"
import time

from tems.collector import BaseCollector, Sample
from tems.plugins import register_collector


@register_collector("radio")
class RadioCollector(BaseCollector):
    """Transmit statistics from the tactical radio's management interface."""

    feature_names = ("tx_bursts", "tx_seconds", "rx_bytes")

    def __init__(self) -> None:
        self._last = self._read_counters()

    def collect(self) -> Sample:
        now = self._read_counters()
        delta = {name: float(now[name] - self._last[name]) for name in self.feature_names}
        self._last = now
        return Sample(timestamp=time.time(), features=delta)

    def close(self) -> None:
        """Release handles; called once when the agent stops."""

    def _read_counters(self) -> dict[str, int]:
        # Read from the device, e.g. a local socket or /sys file.
        return {"tx_bursts": 0, "tx_seconds": 0, "rx_bytes": 0}
```

| Member | Required | Purpose |
|---|---|---|
| `collect() -> Sample` | yes | Return one sample whose `features` contains every name in `feature_names` |
| `feature_names` | yes, if not the built-in set | Feature order the detector will use |
| `realtime` | no (default `True`) | `False` for replay/synthetic sources: the agent does not wait between samples |
| `on_phase_change(phase)` | no | Called when the mission phase changes, e.g. to switch data source or profile |
| `close()` | no | Clean up when the agent stops |
| `__init__(**kwargs)` | no | Constructor arguments passed by `registry.create_collector(name, **kwargs)` |

A `Sample` can also carry context that the detector never sees but TEMS uses:

| Sample field | Used for |
|---|---|
| `endpoints: tuple[Endpoint, ...]` | `Endpoint(ip, port, pid, process)` per active remote connection: blocklist matching, whitelist subjects |
| `top_process: str \| None` | The busiest process: whitelist subject for non-network anomalies |

Fill them in if your source knows them; threat intel and whitelisting then work with your
collector too.

!!! tip "Rates, not totals"
    Report counters as deltas per interval (as the built-in `system` collector does).
    Ever-growing totals look anomalous to every detector.

### Readable explanations for your features

Add labels so operators see "radio transmit bursts" instead of `tx_bursts`:

```python
from tems.explainer import FEATURE_LABELS

FEATURE_LABELS.update({
    "tx_bursts": "radio transmit bursts",
    "tx_seconds": "radio transmit time",
    "rx_bytes": "radio data received",
})
```

and map them to a *possible* MITRE ATT&CK technique, shown in the console panel, the
dashboard and the After-Action Report:

```python
from tems.mitre import Technique, register_technique

register_technique(
    "tx_bursts",
    Technique("T1011", "Exfiltration Over Other Network Medium", "radio exfiltration"),
)
```

Policy rules can then target your features:

```yaml
emcon:
  anomaly_threshold: 0.5
  rules:
    - id: emcon-radio-silence
      features: [tx_bursts, tx_seconds]
      action: isolate_network
```

## Detector plugins

Subclass `BaseDetector` and implement two methods that work on numpy matrices. The base
class converts samples, stores the baseline (used for z-score explanations), checks the
detector is fitted, and handles `save()`/`load()`.

```python title="plugins/mahalanobis.py"
from collections.abc import Sequence

import numpy as np

from tems.collector import FEATURES
from tems.detector import BaseDetector
from tems.plugins import register_detector


@register_detector("mahalanobis")
class MahalanobisDetector(BaseDetector):
    """Distance from the baseline distribution, squashed to [0, 1]."""

    def __init__(self, feature_names: Sequence[str] = FEATURES, scale: float = 10.0) -> None:
        super().__init__(feature_names)
        self.scale = scale

    def fit_matrix(self, X: np.ndarray) -> None:
        self.mean_ = X.mean(axis=0)
        self.inv_cov_ = np.linalg.pinv(np.cov(X, rowvar=False))

    def score_matrix(self, X: np.ndarray) -> np.ndarray:
        diff = X - self.mean_
        distance = np.sqrt(np.einsum("ij,jk,ik->i", diff, self.inv_cov_, diff))
        return 1.0 - np.exp(-distance / self.scale)
```

| Member | Required | Purpose |
|---|---|---|
| `fit_matrix(X)` | yes | Train on an `(n_samples, n_features)` baseline matrix |
| `score_matrix(X) -> ndarray` | yes | One score per row: **higher = more anomalous**, roughly in `[0, 1]` |
| `shap_model` | no | Return a tree model (e.g. a fitted scikit-learn forest) to get SHAP explanations; default `None` uses z-scores |
| `__init__(feature_names, ...)` | no | The CLI passes `feature_names=` from the collector; accept it |

!!! note "Keep the score scale"
    Policy thresholds (`anomaly_threshold`, `min_score`) assume roughly `[0, 1]` with
    higher = worse. Squash unbounded distances (as above) so existing policies stay meaningful.

## Loading plugins

=== "Plugin directory"

    Put plugin files in a directory and pass it to the CLI. Files starting with `_` are skipped.

    ```bash
    tems plugins --plugin-dir ./plugins             # check they are found
    tems run --plugin-dir ./plugins --collector radio --detector mahalanobis
    ```

=== "Installed package"

    Ship plugins as a Python package that declares an entry point in the `tems.plugins`
    group. TEMS imports it at startup and its decorators register the classes:

    ```toml title="pyproject.toml of your plugin package"
    [project.entry-points."tems.plugins"]
    radio = "tems_radio.plugin"
    ```

    ```bash
    pip install tems-radio
    tems plugins            # "radio" is now listed
    ```

    A plugin package that fails to import is logged and skipped, so it cannot stop the agent.

=== "From Python"

    ```python
    from tems.plugins import registry

    registry.load_directory("plugins")
    collector = registry.create_collector("radio")
    detector = registry.create_detector("mahalanobis", feature_names=collector.feature_names)
    ```

## Testing a plugin

Use the same pattern as TEMS's own tests: fit on generated data, then check that obvious
anomalies score higher than normal samples.

```python
from tems.plugins import registry


def test_mahalanobis_flags_outliers():
    registry.load_file("plugins/mahalanobis.py")
    collector = registry.create_collector("synthetic", seed=1)
    detector = registry.create_detector("mahalanobis").fit(collector.collect_many(300))

    normal = collector.collect()
    collector.anomaly_rate = 1.0
    attack = collector.collect()
    assert detector.score(attack) > detector.score(normal)
```

Then run the whole pipeline in dry-run mode:

```bash
tems run --plugin-dir ./plugins --detector mahalanobis --synthetic --iterations 50
```

## Signing plugins (Ed25519)

On fielded devices, require every plugin to be signed by whoever approves plugins:

```bash
# Once, on the approver's (offline) machine
export TEMS_SIGNING_PASSPHRASE='…'           # or you will be prompted
tems generate-plugin-keys --out-dir keys/
#   -> keys/plugin_signing_private.pem (passphrase-protected; keep offline)
#   -> keys/plugin_signing_public.txt, and prints TEMS_PLUGIN_PUBKEY=<base64 public key>

# For each approved plugin version
tems sign-plugin plugins/radio_collector.py --key keys/plugin_signing_private.pem
#   -> plugins/radio_collector.py.sig (ship it next to the plugin)

# On agents (in the service configuration, not a user shell)
export TEMS_PLUGIN_PUBKEY=<base64 public key>
tems run --plugin-dir plugins/ ...
```

With `TEMS_PLUGIN_PUBKEY` set:

- a plugin whose `.sig` is missing, malformed or invalid is **refused**, and TEMS stops
  with an error;
- the signature covers the file *name* and content, so a modified plugin, or a signed
  plugin renamed to replace another one, is refused;
- the bytes that are verified are the bytes that run, because the file is read once and
  executed from memory;
- installed (entry-point) plugins cannot carry a signature, so they are not loaded;
- a malformed key value is an error, never a silent fallback to "unsigned allowed".

The private key is encrypted with the passphrase (PKCS#8, AES-256), so a copied key file
is useless without it. `sign-plugin` and `sign-installation` ask for it, or read
`TEMS_SIGNING_PASSPHRASE`. `--no-passphrase` stores the key unencrypted, for labs only;
signing with such a key prints a warning.

Without `TEMS_PLUGIN_PUBKEY`, each plugin loads with a warning that it is unverified. Use that
for development only. Re-sign a plugin after every change.

## Security considerations

!!! danger "Plugins run with the agent's privileges"
    With `--execute`, TEMS typically runs as root or Administrator. Any plugin it loads
    can do anything on the device.

- Only load plugins you have reviewed, from a directory only administrators can write to.
- On Linux and macOS, TEMS **refuses** plugin files and directories that other users can
  write to (world-writable permission bit).
- Pin plugin package versions, and verify their hashes, in deployment images.
- `BaseDetector.load()` uses joblib (pickle): only load model files you created.
