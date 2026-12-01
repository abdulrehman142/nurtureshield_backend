import json
import socket
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import app as application
from app import app
from nurtureshield.features import (
    FEATURE_NAMES,
    SCHEMA_VERSION,
    canonicalize_url,
    extract_url_features,
)
from nurtureshield.service import MODEL_DIR, Predictor, result_for


def test_corrected_feature_contract():
    assert len(FEATURE_NAMES) == 31
    assert "uses_https" not in FEATURE_NAMES
    assert SCHEMA_VERSION == "nurtureshield-corrected-v1"
    assert canonicalize_url("HTTPS://Example.com/path") == "Example.com/path"
    assert extract_url_features("example.com") == extract_url_features("https://example.com")


def test_configured_artifacts_and_threshold():
    config = json.loads((MODEL_DIR / "final_model_config.json").read_text())
    assert config["feature_count"] == 31
    assert config["threshold"] == 0.50
    assert config["canonicalization_version"] == SCHEMA_VERSION
    assert config["uses_https_removed"] is True
    assert (MODEL_DIR / "hist_gradient_boosting.joblib").is_file()


def test_model_inference_does_not_use_network(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("target network access attempted")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    result = Predictor().predict("https://example.com")
    assert 0 <= result["malicious_probability"] <= 1


@pytest.mark.parametrize(
    "probability, prediction",
    [(0.4999, "legitimate"), (0.50, "malicious"), (1.0, "malicious")],
)
def test_threshold(probability, prediction):
    assert (
        result_for(
            "example.com",
            extract_url_features("example.com"),
            probability,
            0.50,
        )["prediction"]
        == prediction
    )


def test_api_returns_analysis_and_rejects_invalid_urls():
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/nurtureshield/analyze",
            json={"url": "https://example.com"},
            headers={"Origin": "http://localhost:3000"},
        )
        assert response.status_code == 200
        assert set(response.json()) == {
            "url",
            "prediction",
            "malicious_probability",
            "risk_level",
            "decision_source",
            "observed_characteristics",
        }
        invalid = client.post(
            "/api/v1/nurtureshield/analyze",
            json={"url": "javascript:alert(1)"},
            headers={"Origin": "http://localhost:3000"},
        )
        assert invalid.status_code == 422


def test_api_rejects_unapproved_origin():
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/nurtureshield/analyze",
            json={"url": "example.com"},
            headers={"Origin": "https://evil.example"},
        )
        assert response.status_code == 403


def test_api_security_headers_and_safe_validation_errors():
    with TestClient(app) as client:
        oversized = client.post(
            "/api/v1/nurtureshield/analyze",
            content=b"x" * (application.MAX_REQUEST_BODY_BYTES + 1),
            headers={"Origin": "http://localhost:3000", "Content-Type": "application/json"},
        )
        assert oversized.status_code == 413
        assert oversized.headers["cache-control"] == "no-store"
        assert oversized.headers["x-content-type-options"] == "nosniff"
        assert oversized.headers["x-request-id"]

        malformed = client.post(
            "/api/v1/nurtureshield/analyze",
            content=b"{not-json}",
            headers={"Origin": "http://localhost:3000", "Content-Type": "application/json"},
        )
        assert malformed.status_code == 422
        assert malformed.json() == {"detail": "Invalid request."}
        assert "Traceback" not in malformed.text


def test_rate_limit_returns_retry_after(monkeypatch):
    monkeypatch.setattr(application, "RATE_LIMIT_REQUESTS", 1)
    monkeypatch.setattr(application, "_rate_limit_buckets", {})
    with TestClient(app) as client:
        headers = {"Origin": "http://localhost:3000"}
        assert client.post(
            "/api/v1/nurtureshield/analyze",
            json={"url": "example.com"},
            headers=headers,
        ).status_code == 200
        limited = client.post(
            "/api/v1/nurtureshield/analyze",
            json={"url": "example.com"},
            headers=headers,
        )
        assert limited.status_code == 429
        assert limited.headers["retry-after"]
        assert limited.json() == {"detail": "Too many checks. Please wait and try again."}


def test_internal_key_is_exact_and_not_reflected(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("NURTURESHIELD_INTERNAL_API_KEY", "test-only-secret")
    monkeypatch.setattr(application, "_rate_limit_buckets", {})
    with TestClient(app) as client:
        denied = client.post(
            "/api/v1/nurtureshield/analyze",
            json={"url": "example.com"},
            headers={"X-NurtureShield-API-Key": "wrong"},
        )
        assert denied.status_code == 403
        accepted = client.post(
            "/api/v1/nurtureshield/analyze",
            json={"url": "example.com"},
            headers={"X-NurtureShield-API-Key": "test-only-secret"},
        )
        assert accepted.status_code == 200
        assert "test-only-secret" not in accepted.text


def test_extension_ids_are_exactly_allowlisted():
    allowed = "a" * 32
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("NURTURESHIELD_EXTENSION_IDS", allowed)
        assert application._extension_origin_allowed(f"chrome-extension://{allowed}")
        assert not application._extension_origin_allowed(
            f"chrome-extension://{'b' * 32}"
        )


def test_api_trust_and_normalization():
    with TestClient(app) as client:
        def check(url):
            response = client.post("/api/v1/nurtureshield/analyze", json={"url": url},
                                   headers={"Origin": "http://localhost:3000"})
            assert response.status_code == 200
            return response.json()

        for url in ("google.com", "www.google.com", "https://www.youtube.com/watch?v=abc",
                    "en.wikipedia.org/wiki/Flower", "khanacademy.org"):
            result = check(url)
            assert (result["prediction"], result["risk_level"]) == ("legitimate", "low")
            assert result["malicious_probability"] is None
        assert check("www.example.com?page=2")["url"] == "www.example.com?page=2"
        assert check("google.com.example.org")["decision_source"] == "lookalike_host"


@pytest.mark.parametrize("url,source", [
    ("HTTPS://WWW.MICROSOFT.COM.:443/", "trusted_host"),
    ("microsoft.com", "trusted_host"),
    ("rnicrosoft.com", "lookalike_host"),
    ("microsoft.com/docs/" + "a" * 32000, "trusted_host"),
    ("https://" + "microsоft".encode("idna").decode() + ".com/", "lookalike_host"),
    ("login.rnicrosoft.com", "lookalike_host"),
    ("microsоft.com", "lookalike_host"),  # Cyrillic o
    ("example.org/rnicrosoft.com", "model"),
    ("microsoft.com/?next=https://example.org", "model"),
    ("microsoft.com/" + "x" * 32000 + "?next=https%3A%2F%2Frnicrosoft.com", "lookalike_host"),
])
def test_full_url_analysis(url, source):
    with TestClient(app) as client:
        response = client.post("/api/v1/nurtureshield/analyze", json={"url": url})
    assert response.status_code == 200
    result = response.json()
    assert result["url"] == url
    assert result["decision_source"] == source
    if source == "lookalike_host":
        assert (result["prediction"], result["risk_level"]) == ("malicious", "high")
        assert "visually resembles microsoft.com" in result["observed_characteristics"][0]


def test_chunked_request_cannot_exceed_body_limit(monkeypatch):
    monkeypatch.setattr(application, "MAX_REQUEST_BODY_BYTES", 128)
    with TestClient(app) as client:
        response = client.post("/api/v1/nurtureshield/analyze",
                               content=iter([b'{"url":"example.com/', b'x' * 130, b'"}']),
                               headers={"Content-Type": "application/json"})
    assert response.status_code == 413


def endpoint(url):
    with TestClient(app) as client:
        response = client.post("/api/v1/nurtureshield/analyze", json={"url": url},
                               headers={"Origin": "http://localhost:3000"})
    assert response.status_code == 200
    result = response.json()
    assert result["url"] == url
    return result


@pytest.mark.parametrize("url,verdict,source,evidence", [
    ("раypal.com", "malicious", "lookalike_host", "paypal.com"),
    ("xn--ypal-43d9g.com", "malicious", "lookalike_host", "paypal.com"),
    ("gіthub.com", "malicious", "lookalike_host", "github.com"),
    ("microsfot.co.uk/login", "malicious", "model", "microsoft.com"),
    ("apple.com.signin.example.co.uk", "malicious", "lookalike_host", "destination domain example.co.uk"),
    ("apple.com.signin.orchard.github.io", "malicious", "lookalike_host", "destination domain orchard.github.io"),
    ("a1b2c3-orchard.example/login", "malicious", "model", "unusual digit pattern"),
    ("bücher.de", "legitimate", "model", "Unicode"),
    ("例え.jp", "legitimate", "model", "Unicode"),
    ("go.com", "legitimate", "model", ""),
    ("x.com", "legitimate", "model", ""),
    ("github.com", "legitimate", "model", ""),
    ("orchard-notes.org", "legitimate", "model", ""),
    ("microsoft.com/login", "legitimate", "trusted_host", ""),
    ("microsoft.com/#/go?next=//rnicrosoft.com", "malicious", "lookalike_host", "rnicrosoft.com"),
    ("microsoft.com/?next=https%3A%2F%2Fmicrosoft.com%2F%3Furl%3D%2F%2Frnicrosoft.com",
     "malicious", "lookalike_host", "rnicrosoft.com"),
])
def test_endpoint_regressions(url, verdict, source, evidence, monkeypatch):
    monkeypatch.setattr(application, "_rate_limit_buckets", {})
    result = endpoint(url)
    assert (result["prediction"], result["decision_source"]) == (verdict, source)
    assert evidence in " ".join(result["observed_characteristics"])
    if source != "trusted_host":
        assert 0 <= result["malicious_probability"] <= 1


def test_reference_configuration_is_independent_of_trust(monkeypatch):
    from nurtureshield import policy

    monkeypatch.setattr(policy, "BRANDS", policy.BRANDS + ("moonquill.co.uk", "ab.com"))
    assert endpoint("moonquill.co.uk")["decision_source"] == "model"
    assert endpoint("rnoonquill.co.uk")["decision_source"] == "lookalike_host"
    assert endpoint("ac.com")["decision_source"] == "model"


def test_full_text_reaches_model_and_policy(monkeypatch):
    from nurtureshield import service

    monkeypatch.setattr(application, "_rate_limit_buckets", {})
    padding = "a" * 33000
    path = "orchard-notes.org/" + padding
    query = "microsoft.com/?utm_source=" + padding
    with patch.object(service, "feature_frame", wraps=service.feature_frame) as extractor:
        for url, source, verdict in [
            (path, "model", "legitimate"),
            (query, "trusted_host", "legitimate"),
            (query + "&next=//rnicrosoft.com", "lookalike_host", "malicious"),
            ("microsoft.com/" + padding + "/verify/password", "model", None),
        ]:
            result = endpoint(url)
            extractor.assert_called_with([url])
            assert result["decision_source"] == source
            if verdict:
                assert result["prediction"] == verdict
            else:
                assert "password, verify" in result["observed_characteristics"][0]


def test_model_probability_is_independent_of_rule():
    result = endpoint("rnicrosoft.com")
    assert result["prediction"] == "malicious"
    assert result["malicious_probability"] == pytest.approx(0.2851288186)


@pytest.mark.parametrize("url", ["http://localhost/", "https://[::1]/", "http://intranet_server/",
                                 "https://user:pass@microsoft.com/", "https://microsoft.com:4430/"])
def test_other_authorities_are_scored(url):
    assert endpoint(url)["decision_source"] == "model"


def test_idn_spellings_share_model_input_and_preserve_original():
    unicode_url = "https://bücher.de:8443/例?q=xn--bcher-kva.de#end"
    ascii_url = unicode_url.replace("bücher.de", "xn--bcher-kva.de", 1)
    a, b = endpoint(unicode_url), endpoint(ascii_url)
    assert a["decision_source"] == b["decision_source"] == "model"
    assert a["malicious_probability"] == b["malicious_probability"]
    assert endpoint("xn--bcher-kva.de")["prediction"] == "legitimate"


def test_unlisted_domain_inside_subdomain():
    result = endpoint("orchard.org.signin.harbor.example")
    assert result["decision_source"] == "model"
    assert any("orchard.org before the destination domain harbor.example" in reason
               for reason in result["observed_characteristics"])
