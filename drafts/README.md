# Drafts

Unfinished or unvalidated detection work lives here. Drafts are **not** validated by CI and must **not** be deployed.

## Promote a draft to a detection package

1. Complete the package:
   - `detection.yml` metadata
   - production query (and backtest for Splunk)
   - validation results recorded in docs
   - markdown documentation
2. Move the package to the correct platform folder:
   - Splunk: `detections/<package>/`
   - Elastic: `Elasticsearch/detections/<package>/`
3. Run the validator from the repository root:

   ```powershell
   python scripts/validate_detections.py
   ```

4. Commit, push your branch, and open a PR.
