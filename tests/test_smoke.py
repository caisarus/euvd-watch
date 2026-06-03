from typer.testing import CliRunner

from euvd_watch import __version__
from euvd_watch.cli import app


def test_version_constant():
    assert __version__ == "0.0.1"


def test_cli_version():
    result = CliRunner().invoke(app, ["version"])
    assert result.exit_code == 0
    assert "euvd-watch" in result.stdout
