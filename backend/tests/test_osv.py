
import requests
from unittest.mock import patch, Mock

from app.osv_client import query_osv, scan_components
from app.sbom_parser import Component


def test_query_osv_success():
    """Check that OSV receives the correct package information."""

    mock_response = Mock()
    mock_response.json.return_value = {"vulns": []}

    with patch("app.osv_client.requests.post", return_value=mock_response) as mock_post:
        result = query_osv("requests", "2.31.0", "PyPI")

    assert result == {"vulns": []}

    payload = mock_post.call_args.kwargs["json"]

    assert payload["package"]["name"] == "requests"
    assert payload["package"]["ecosystem"] == "PyPI"
    assert payload["version"] == "2.31.0"


def test_query_osv_missing_details():
    """Check that missing package details are rejected."""

    try:
        query_osv("", "1.0.0", "PyPI")
        assert False, "Expected ValueError"
    except ValueError:
        pass


def test_vulnerable_component():
    """Check that vulnerabilities are correctly identified."""

    component = Component(
        name="requests",
        version="2.31.0",
        purl="pkg:pypi/requests@2.31.0",
        ecosystem="PyPI",
    )

    fake_vulnerability = {
        "id": "GHSA-TEST-1234"
    }

    with patch(
        "app.osv_client.query_osv",
        return_value={"vulns": [fake_vulnerability]}
    ):
        results = scan_components([component])

    assert results[0]["status"] == "VULNERABLE"
    assert len(results[0]["vulnerabilities"]) == 1


def test_safe_component():
    """Check that a package without known findings is marked safe."""

    component = Component(
        name="clean-package",
        version="1.0.0",
        purl="pkg:pypi/clean-package@1.0.0",
        ecosystem="PyPI",
    )

    with patch(
        "app.osv_client.query_osv",
        return_value={"vulns": []}
    ):
        results = scan_components([component])

    assert results[0]["status"] == "NO_KNOWN_VULNERABILITIES"


def test_unsupported_component():
    """Check that unsupported components are identified."""

    component = Component(
        name="unknown-package",
        version="1.0.0",
        purl=None,
        ecosystem=None,
    )

    results = scan_components([component])

    assert results[0]["status"] == "UNSUPPORTED"


def test_api_timeout():
    """Check that API failures are not marked as safe."""

    component = Component(
        name="requests",
        version="2.31.0",
        purl="pkg:pypi/requests@2.31.0",
        ecosystem="PyPI",
    )

    with patch(
        "app.osv_client.query_osv",
        side_effect=requests.Timeout("Connection timed out")
    ):
        results = scan_components([component])

    assert results[0]["status"] == "ERROR"
    assert results[0]["vulnerabilities"] == []
