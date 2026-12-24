# Contributing

Thanks for taking a look. For now LoopHound takes issues, not pull
requests: bug reports, wrong verdicts and feature requests are very
welcome, and code changes are made by the maintainers.

## Reporting a bug or a wrong verdict

Open an issue with the matching template. The most useful details:

- `loophound --version`, your OS, Docker version, and Harbor version;
- the command you ran;
- for a wrong verdict: the task (a public one, or a minimal task that
  shows the same thing), the verdict you got and the one you expected,
  and the finding's `evidence` block from the JSON report.

Do not post step-by-step loopholes for environments whose maintainers
have not been told yet. Describe the class of problem, or report it to
the maintainers first (see the README's disclosure policy). A security
problem in LoopHound itself goes through [SECURITY.md](SECURITY.md).

## Running the checks locally

LoopHound uses [uv](https://docs.astral.sh/uv/).

```sh
uv sync --locked
uv run ruff check
uv run ruff format --check
uv run mypy
uv run pytest
```

The shell-script tests need a POSIX shell, so some are skipped on
Windows. Tests never call a model and never start Docker.
