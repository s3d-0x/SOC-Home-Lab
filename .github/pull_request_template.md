## Summary

<!-- What detection or repository change does this PR add/update? -->

## Detection-as-Code checklist

- [ ] Change is on a feature branch (not `main`)
- [ ] Elastic packages are under `detections/<package>/` with `detection.yml`, `search.esql`, and `detection.md`
- [ ] `elastic.rule_id` is a unique UUIDv4 (not the placeholder all-zero UUID)
- [ ] Query is scoped (index pattern is not `*`, no unbounded `FROM *`)
- [ ] `validation.status` is set; unfinished work stays in `drafts/`
- [ ] No secrets, API keys, tokens, or credentials are committed
- [ ] Local validation passes:

  ```powershell
  python scripts/validate_detections.py
  ```
