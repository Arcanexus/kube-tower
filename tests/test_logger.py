import json
import logging

import pytest

from kube_tower.logger import get_logger


@pytest.mark.parametrize("fmt", ["json", "logfmt", "custom"])
def test_formats(fmt, capsys):
    logger = get_logger(f"kt-test-{fmt}", level=logging.DEBUG, format_type=fmt)
    for level in ("debug", "info", "warning", "error", "critical"):
        getattr(logger, level)(f"{level} UP DOWN message")
    out, err = capsys.readouterr()
    assert "info UP" in out or "info" in out
    assert "critical" in err and "warning" in out
    if fmt == "json":
        assert json.loads(out.splitlines()[-1])["level"] == "WARNING"
    if fmt == "logfmt":
        assert "level=INFO" in out


@pytest.mark.parametrize("fmt", ["json", "logfmt", "custom"])
def test_exceptions_keep_their_traceback(fmt, capsys):
    logger = get_logger(f"kt-test-exc-{fmt}", format_type=fmt)
    try:
        raise RuntimeError("cluster unreachable")
    except RuntimeError:
        logger.exception("scan failed")
    err = capsys.readouterr().err
    assert "scan failed" in err and "RuntimeError: cluster unreachable" in err and "Traceback" in err
    if fmt == "json":
        assert "RuntimeError" in json.loads(err)["exception"]
    if fmt == "logfmt":
        assert len(err.strip().splitlines()) == 1
