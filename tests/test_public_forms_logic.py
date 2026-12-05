import base64

import pytest

import public_forms as pf


def _schema():
    return pf.validate_schema_snapshot([
        {"id": 1, "name": "Nom", "type": "text", "required": True},
        {"id": 2, "name": "Email", "type": "email", "required": True},
        {"id": 3, "name": "Tel", "type": "phone", "required": False},
        {"id": 4, "name": "Avis", "type": "list", "required": True, "options": ["Oui", "Non"]},
        {"id": 5, "name": "Num", "type": "auto_number", "required": False},
        {"id": 6, "name": "Photo", "type": "image", "required": False},
        {"id": 7, "name": "Signature", "type": "signature", "required": True},
    ])


def test_schema_rejects_empty_list_options():
    with pytest.raises(ValueError):
        pf.validate_schema_snapshot([{"id": 1, "name": "Avis", "type": "list", "required": True, "options": []}])


def test_schema_rejects_unknown_type():
    with pytest.raises(ValueError):
        pf.validate_schema_snapshot([{"id": 1, "name": "X", "type": "bogus", "required": False}])


def test_schema_rejects_duplicate_ids():
    with pytest.raises(ValueError):
        pf.validate_schema_snapshot([
            {"id": 1, "name": "A", "type": "text", "required": False},
            {"id": 1, "name": "B", "type": "text", "required": False},
        ])


def _png_data_url():
    png_1x1 = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
    )
    return "data:image/png;base64," + base64.b64encode(png_1x1).decode()


def test_valid_submission():
    schema = _schema()
    values, media, errors = pf.validate_submission(
        schema,
        fields={"1": "Alice", "2": "alice@example.com", "3": "622334455", "4": "Oui", "7": _png_data_url()},
        files={},
    )
    assert errors == []
    assert values == {"1": "Alice", "2": "alice@example.com", "3": "622334455", "4": "Oui"}
    assert "7" in media


def test_invalid_submission_reports_all_errors():
    schema = _schema()
    _, _, errors = pf.validate_submission(
        schema,
        fields={"1": "", "2": "bad-email", "3": "12", "4": "Peut-etre", "7": ""},
        files={},
    )
    assert len(errors) == 5  # name, email, phone, list, signature


def test_auto_number_never_accepted():
    schema = _schema()
    values, _, errors = pf.validate_submission(
        schema,
        fields={"1": "Alice", "2": "a@b.co", "4": "Oui", "5": "9999", "7": _png_data_url()},
        files={},
    )
    assert "5" not in values
    assert errors == []


def test_required_image_without_file_errors():
    schema = pf.validate_schema_snapshot([{"id": 1, "name": "Photo", "type": "image", "required": True}])
    _, _, errors = pf.validate_submission(schema, fields={}, files={})
    assert len(errors) == 1


def test_oversized_signature_rejected():
    schema = pf.validate_schema_snapshot([{"id": 1, "name": "Signature", "type": "signature", "required": True}])
    huge = "data:image/png;base64," + base64.b64encode(b"0" * (pf.MAX_SIGNATURE_BYTES + 10)).decode()
    _, _, errors = pf.validate_submission(schema, fields={"1": huge}, files={})
    assert len(errors) == 1


def test_token_hash_is_stable_and_not_reversible():
    token = pf.generate_token()
    assert len(token) > 30
    h1, h2 = pf.hash_token(token), pf.hash_token(token)
    assert h1 == h2
    assert h1 != token


def test_render_form_html_contains_camera_capture_only_when_closed():
    schema = pf.validate_schema_snapshot([{"id": 1, "name": "Photo", "type": "image", "required": False}])

    class Link:
        mode = "closed"
        title = "T"
        intro_text = ""
        accent_hex = "#0E7C86"
        logo_base64 = None
        layout_key = "classic"
        theme_variant = "light"
        tone = "formal"

    closed_html = pf.render_form_html(Link(), schema, "tok")
    assert 'capture="environment"' in closed_html

    Link.mode = "open"
    open_html = pf.render_form_html(Link(), schema, "tok")
    assert 'capture="environment"' not in open_html
