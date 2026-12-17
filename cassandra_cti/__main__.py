# CassandraCTI - Modular Cyber Threat Intelligence Aggregator
# Copyright (C) 2025 Franck Ferman
# __main__.py
"""Run the CLI via ``python -m cassandra_cti``. The GUI runner relies on this
as its last-resort way to reach the CLI when no console script is on PATH."""
from .cli import app


def main() -> None:
    """Invoke the Typer CLI application."""
    app()


if __name__ == "__main__":
    main()
