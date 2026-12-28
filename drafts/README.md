# Drafts

Unfinished or unvalidated Elastic detection work lives here. Drafts are **not** validated by CI and must **not** be deployed.

## Promote a draft to a detection package

1. Complete the package:
   - `detection.yml` metadata and Elastic rule settings
   - ES|QL query (`search.esql`)
   - validation results recorded in docs
   - markdown documentation
2. Move the package to `detections/<package>/`.
3. Run the validator from the repository root:

   ```powershell
   python scripts/validate_detections.py
   ```

4. Commit, push your branch, and open a PR.
