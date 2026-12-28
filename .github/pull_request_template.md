## Summary

<!-- What detection or repository change does this PR add/update? -->

## Detection-as-Code checklist

- [ ] Change is on a feature branch (not `main`)
- [ ] Splunk packages are under `detections/<package>/` with `detection.yml`, `search.spl`, `backtest.spl`, and `.md` docs
- [ ] Elastic packages are under `Elasticsearch/detections/<package>/` with `detection.yml`, `search.esql`, and `detection.md`
- [ ] Query is scoped (no `index=*`, no broken `src_ip=*` filter)
- [ ] Backtest query uses `earliest=0` and results are recorded in docs
- [ ] `validation.backtest.status` is `passed` (unfinished work stays in `drafts/`)
- [ ] No secrets, API keys, tokens, or credentials are committed
- [ ] Local validation passes:

  ```powershell
  python scripts/validate_detections.py
  ```
