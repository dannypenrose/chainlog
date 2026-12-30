# Contributing

Thanks for taking a look. chainlog is small on purpose, so small, focused pull requests are easiest to review.

- **Big changes:** open an issue first so we can agree the approach before you write code.
- **Bugs:** use the bug template, with the exact commands and the smallest log that shows it. Use fake data only.
- **Security issues:** do not open an issue; see [SECURITY.md](SECURITY.md).

## Set up

```bash
git clone https://github.com/dannypenrose/chainlog
cd chainlog
uv sync --extra sign       # or: python -m pip install -e ".[sign]"
```

## Run the tests and lint

```bash
python -m unittest discover -s tests -t .      # also run once without the sign extra
uvx ruff check .
uvx ruff format --check .
```

With the `sign` extra installed one test is skipped (it only runs when `cryptography` is absent); without it the signing tests are skipped. CI runs both.

## Pull requests

- One logical change per PR, with tests.
- Add a line under `Unreleased` in [CHANGELOG.md](CHANGELOG.md).
- Update the README if behaviour or commands change.
- The core stays standard library only; `cryptography` is an optional extra.

By contributing you agree your work is released under the [MIT licence](LICENSE).
