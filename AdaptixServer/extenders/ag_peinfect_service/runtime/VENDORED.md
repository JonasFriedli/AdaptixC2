# Vendored Python runtime

Self-contained dependencies for `ag_peinfect_service`. Nothing is downloaded or
looked up at install/runtime — the plugin runs the system `python3` with
`PYTHONPATH=<extender>/runtime`.

| Path                        | Source                                              | Version / Commit        | License |
|-----------------------------|-----------------------------------------------------|-------------------------|---------|
| `pe_infector/`              | https://github.com/ugurcanates/pe-infector          | v3.1 (local checkout, Oct 2025) | MIT (`LICENSE.pe-infector`) |
| `pefile.py`, `peutils.py`, `ordlookup/` | https://github.com/erocarrera/pefile    | 2024.8.26               | BSD-2-Clause (`LICENSE.pefile`) |
| `infect_cli.py`             | this repository (our headless driver)               | —                       | same as extender |

Only `pe_infector.infector` / `pe_infector.models` are imported at runtime;
the msfvenom integration (`payloads.py`, `cli.py`) is kept solely to stay
byte-identical with upstream for easy refresh, and is never executed by us.

## Refreshing the vendored copies

Manual, on purpose — there is no refresh automation in `setup.sh`. When you decide to update:

1. Copy `pe_infector/` from a pe-infector checkout over `runtime/pe_infector/`.
2. Copy `pefile.py`, `peutils.py`, `ordlookup/` from a `pip install pefile` site-packages
   (or the upstream repo) over the ones in `runtime/`.
3. Refresh the two `LICENSE.*` files if versions changed, update the table above.
4. Delete any `__pycache__/` directories, then `./setup.sh --ax ../AdaptixC2 peinfect`
   and commit.
