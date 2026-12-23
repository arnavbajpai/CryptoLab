# Contributing to CryptoLab

CryptoLab is an experimental library. Contributions that clarify how a
construction works, fix incorrect behavior or improve packaging are welcome.
For sensitive issues, follow [the security policy](SECURITY.md).

## Set up a checkout

Fork the repository, clone your fork and create a branch for one change.
Use Python 3.11 through 3.14. From the folder containing `pyproject.toml`,
activate a virtual environment as described in the [README](README.md#getting-started).

```sh
git switch -c improve-padding-docs
python -m pip install -e ".[dev]"
```

The editable installation picks up Python source changes immediately.
Reinstall after changing package metadata or dependencies.

## Make and check a change

- Put implementation code in the appropriate subpackage under `src/cryptolab/`.
  Keep internal helpers private. For a new public name, update the domain and
  root exports together and document any compatibility implications.
- Annotate functions and use Google-style docstrings for public calls. Explain
  byte lengths, units, return order, exceptions and failure values where relevant.
- Add a test under the matching domain in `tests/`. Use synthetic inputs.
  Distinguish locally recorded regression values from independently sourced
  test vectors and cite the source of any external vector.
- Update the README, examples and [unreleased changes](CHANGELOG.md) as needed.

Run these commands from the repository root before opening a pull request.

```sh
ruff format --check src/cryptolab tests examples
ruff check src/cryptolab tests examples
mypy
python -I -m unittest discover -s tests
```

To apply formatting, run `ruff format src/cryptolab tests examples`.
For packaging changes, build into an empty directory and check both artifacts.

```sh
python -m build --outdir build/check
python -m twine check --strict build/check/*
```

CI builds a wheel from the source distribution and tests that wheel on
Linux, macOS and Windows. It also executes the README examples and scripts.

## Submit a pull request

Keep commits focused. Describe the behavior before and after the change,
list the checks you ran and flag changes to imports, accepted inputs or
return values. Use only material you have permission to distribute under
the project's MIT license.
