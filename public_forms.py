"""Public web forms: a unique link lets someone without the Tablyo app fill
in a row for one of the account's tables. Pure logic only (token handling,
field validation, HTML rendering, Turnstile check) — this module never
imports `main`, so `main` can import it without a circular dependency, the
same shape as `play_billing.py`/`privacy.py`.

Security notes kept in sync with the implementation plan:
- Tokens are long random strings (`generate_token`); only their SHA-256
  hash (`hash_token`) is ever stored, so a database leak does not expose a
  usable link.
- `validate_submission` mirrors the app's own per-field rules closely
  enough to reject obviously bad data at the door, but it is defense in
  depth, not the single source of truth: the app re-validates for real when
  it imports a row (same as any row typed directly into the app).
- `auto_number` columns are never accepted from an outside submission —
  assigning them happens at import, in the app, to avoid collisions between
  submissions arriving at the same time.
"""

import base64
import hashlib
import html
import os
import re
import secrets
from datetime import datetime

import requests

# Must stay in sync with lib/data/models/column_type.dart's ColumnType.code.
COLUMN_TYPES = {
    "text", "number", "phone", "email", "date", "date_time", "time",
    "list", "auto_number", "long_text", "signature", "image",
}
MEDIA_TYPES = {"signature", "image"}

MAX_IMAGE_BYTES = 4 * 1024 * 1024
MAX_SIGNATURE_BYTES = 1 * 1024 * 1024

LAYOUT_KEYS = ["classic", "banner", "split", "bold", "minimal", "sidebar"]
THEME_VARIANTS = ["light", "dark"]
TONES = ["formal", "friendly"]

TURNSTILE_SITE_KEY = os.getenv("TURNSTILE_SITE_KEY", "").strip()
TURNSTILE_SECRET_KEY = os.getenv("TURNSTILE_SECRET_KEY", "").strip()


# ─── Tokens ───

def generate_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


# ─── Schema snapshot (taken at link creation) ───

def validate_schema_snapshot(columns: list) -> list:
    """Checks the column snapshot sent when a link is created. Raises
    ValueError with a message safe to show the account owner."""
    if not columns:
        raise ValueError("La table n'a aucune colonne.")
    seen_ids = set()
    cleaned = []
    for c in columns:
        cid = c.get("id")
        name = (c.get("name") or "").strip()
        ctype = c.get("type")
        if cid is None or not name or ctype not in COLUMN_TYPES:
            raise ValueError("Colonne invalide dans le schéma envoyé.")
        if cid in seen_ids:
            raise ValueError("Colonnes en double dans le schéma envoyé.")
        seen_ids.add(cid)
        options = [str(o) for o in (c.get("options") or []) if str(o).strip()]
        if ctype == "list" and not options:
            raise ValueError(f"La colonne « {name} » (liste) n'a aucune option.")
        cleaned.append({
            "id": cid, "name": name, "type": ctype,
            "required": bool(c.get("required")), "options": options,
        })
    return cleaned


# ─── Submission validation ───

def _is_valid_email(value: str) -> bool:
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", value))


def _digit_count(value: str) -> int:
    return sum(1 for ch in value if ch.isdigit())


def decode_data_url(value: str) -> bytes:
    """Decodes a `data:image/png;base64,...` string — the hidden field
    written by the signature pad's own JS. Raises ValueError if malformed."""
    if not value.startswith("data:") or ";base64," not in value:
        raise ValueError("Signature invalide.")
    _, b64 = value.split(";base64,", 1)
    try:
        return base64.b64decode(b64, validate=True)
    except Exception as e:
        raise ValueError("Signature illisible.") from e


def validate_submission(schema: list, fields: dict, files: dict):
    """`fields` is the plain text form fields (keyed by str(column id),
    signatures included — the canvas writes its PNG as a base64 data URL
    into a hidden text field). `files` is the uploaded binary content for
    `image` columns only (keyed the same way), already read into bytes.
    Returns (values, media, errors): `values` are the plain row values,
    `media` the raw picture bytes for signature/image columns, `errors` a
    list of French messages safe to show the person filling the form."""
    values, media, errors = {}, {}, []
    for col in schema:
        key = str(col["id"])
        ctype = col["type"]
        if ctype == "auto_number":
            continue
        if ctype == "signature":
            raw_value = (fields.get(key) or "").strip()
            if not raw_value:
                if col["required"]:
                    errors.append(f"« {col['name']} » est obligatoire.")
                continue
            try:
                raw = decode_data_url(raw_value)
            except ValueError:
                errors.append(f"« {col['name']} » est illisible.")
                continue
            if len(raw) > MAX_SIGNATURE_BYTES:
                errors.append(f"« {col['name']} » dépasse la taille autorisée.")
                continue
            media[key] = raw
            continue
        if ctype == "image":
            raw = files.get(key)
            if not raw:
                if col["required"]:
                    errors.append(f"« {col['name']} » est obligatoire.")
                continue
            if len(raw) > MAX_IMAGE_BYTES:
                errors.append(f"« {col['name']} » dépasse la taille autorisée.")
                continue
            media[key] = raw
            continue
        raw_value = (fields.get(key) or "").strip()
        if not raw_value:
            if col["required"]:
                errors.append(f"« {col['name']} » est obligatoire.")
            continue
        if ctype == "email" and not _is_valid_email(raw_value):
            errors.append(f"« {col['name']} » n'est pas un e-mail valide.")
            continue
        if ctype == "phone" and _digit_count(raw_value) < 6:
            errors.append(f"« {col['name']} » n'est pas un numéro valide.")
            continue
        if ctype == "number":
            try:
                float(raw_value.replace(",", "."))
            except ValueError:
                errors.append(f"« {col['name']} » n'est pas un nombre.")
                continue
        if ctype == "list" and raw_value not in col["options"]:
            errors.append(f"« {col['name']} » : choix invalide.")
            continue
        values[key] = raw_value
    return values, media, errors


# ─── Turnstile (CAPTCHA for the open/anonymous link) ───

def verify_turnstile(response_token: str, remote_ip: str) -> bool:
    if not TURNSTILE_SECRET_KEY:
        return False
    try:
        res = requests.post(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data={"secret": TURNSTILE_SECRET_KEY, "response": response_token, "remoteip": remote_ip},
            timeout=10,
        )
        return bool(res.json().get("success"))
    except Exception as e:
        print(f"❌ [TURNSTILE] Exception : {e}")
        return False


# ─── Rendering: shared look ───

_PAGE_SHELL = """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>{css}</style>
</head>
<body class="layout-{layout} theme-{theme}">
{body}
</body>
</html>"""


def _css(accent_hex: str, layout_key: str, theme_variant: str) -> str:
    accent = accent_hex if re.match(r"^#[0-9A-Fa-f]{6}$", accent_hex or "") else "#0E7C86"
    dark = theme_variant == "dark"
    bg = "#0B1F2A" if dark else "#F3F5F4"
    card_bg = "#132734" if dark else "#FFFFFF"
    text = "#F3F5F4" if dark else "#0B1F2A"
    muted = "#9FB0B8" if dark else "#4A5B66"
    border = "#1E3A47" if dark else "#E2E8F0"
    return f"""
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: {bg}; color: {text}; font-family: 'Inter', Arial, sans-serif; }}
.wrap {{ max-width: 560px; margin: 0 auto; padding: 24px 16px 48px; }}
.header {{ padding: 28px 24px; border-radius: 20px; margin-bottom: 20px; }}
.layout-classic .header, .layout-split .header, .layout-sidebar .header {{ background: {card_bg}; border: 1px solid {border}; }}
.layout-classic .header {{ text-align: center; }}
.layout-split .header {{ text-align: left; border-left: 6px solid {accent}; }}
.layout-sidebar .header {{ text-align: left; border-top: 6px solid {accent}; }}
.layout-minimal .header {{ background: transparent; border: none; border-radius: 0; text-align: center; padding: 8px 4px 24px; margin-bottom: 8px; }}
.layout-banner .header {{ background: {accent}; color: #fff; text-align: center; }}
.layout-bold .header {{ background: {accent}; color: #fff; text-align: center; border-radius: 0; margin: -24px -16px 24px; padding: 40px 24px; }}
.header h1 {{ font-family: 'Manrope', Arial, sans-serif; font-size: 22px; margin: 0 0 6px; }}
.layout-bold .header h1 {{ font-size: 27px; }}
.header p {{ margin: 0; color: inherit; opacity: .85; font-size: 14px; }}
.layout-classic .header p, .layout-split .header p, .layout-sidebar .header p, .layout-minimal .header p {{ color: {muted}; opacity: 1; }}
.logo {{ max-height: 48px; max-width: 160px; margin-bottom: 12px; }}
.card {{ background: {card_bg}; border: 1px solid {border}; border-radius: 20px; padding: 24px; }}
.field {{ margin-bottom: 18px; }}
label {{ display: block; font-size: 13px; font-weight: 600; margin-bottom: 6px; color: {text}; }}
.req {{ color: {accent}; }}
input, select, textarea {{ width: 100%; padding: 11px 13px; border-radius: 14px; border: 1px solid {border}; background: {bg if dark else "#FFFFFF"}; color: {text}; font-size: 15px; font-family: inherit; }}
textarea {{ min-height: 90px; resize: vertical; }}
canvas.sig {{ width: 100%; height: 160px; border-radius: 14px; border: 1px solid {border}; background: #fff; touch-action: none; }}
.sig-clear {{ margin-top: 6px; font-size: 13px; color: {muted}; background: none; border: none; text-decoration: underline; cursor: pointer; padding: 0; }}
button.submit {{ width: 100%; padding: 14px; border-radius: 14px; border: none; background: {accent}; color: #fff; font-size: 16px; font-weight: 700; cursor: pointer; margin-top: 8px; }}
.err {{ background: #FCE8E6; color: #8A2E25; border-radius: 12px; padding: 10px 14px; margin-bottom: 16px; font-size: 14px; }}
.ok {{ text-align: center; padding: 48px 24px; }}
.foot {{ text-align: center; font-size: 12px; color: {muted}; margin-top: 28px; padding-top: 16px; border-top: 1px solid {border}; }}
.foot strong {{ color: {text}; }}
.cf-turnstile {{ margin-bottom: 16px; }}
"""


def _tone_intro(tone: str, default_intro: str) -> str:
    if default_intro:
        return default_intro
    if tone == "friendly":
        return "Merci de prendre un instant pour répondre — ça ne prend que quelques minutes !"
    return "Merci de renseigner les informations ci-dessous."


_FIELD_TEMPLATES = {
    "text": '<input type="text" name="f_{id}" {req}>',
    "long_text": '<textarea name="f_{id}" {req}></textarea>',
    "email": '<input type="email" name="f_{id}" {req}>',
    "phone": '<input type="tel" name="f_{id}" {req}>',
    "number": '<input type="text" inputmode="decimal" name="f_{id}" {req}>',
    "date": '<input type="date" name="f_{id}" {req}>',
    "date_time": '<input type="datetime-local" name="f_{id}" {req}>',
    "time": '<input type="time" name="f_{id}" {req}>',
}


def _render_field(col: dict, mode: str) -> str:
    cid, name, ctype = col["id"], html.escape(col["name"]), col["type"]
    if ctype == "auto_number":
        return ""
    req_attr = "required" if col["required"] else ""
    star = ' <span class="req">*</span>' if col["required"] else ""
    label = f'<label>{name}{star}</label>'
    if ctype == "list":
        opts = "".join(f'<option value="{html.escape(o)}">{html.escape(o)}</option>' for o in col["options"])
        placeholder = "" if col["required"] else '<option value="" selected></option>'
        field = f'<select name="f_{cid}" {req_attr}>{placeholder}{opts}</select>'
    elif ctype == "signature":
        field = (
            f'<canvas class="sig" id="sig_{cid}" data-target="sigval_{cid}"></canvas>'
            f'<button type="button" class="sig-clear" data-clear="sig_{cid}">Effacer</button>'
            f'<input type="hidden" name="f_{cid}" id="sigval_{cid}">'
        )
    elif ctype == "image":
        capture = ' capture="environment"' if mode == "closed" else ""
        field = f'<input type="file" accept="image/*"{capture} name="file_{cid}" {req_attr}>'
    else:
        field = _FIELD_TEMPLATES.get(ctype, _FIELD_TEMPLATES["text"]).format(id=cid, req=req_attr)
    return f'<div class="field">{label}{field}</div>'


_SIGNATURE_JS = """
document.querySelectorAll('canvas.sig').forEach(function(cv){
  var ctx = cv.getContext('2d'), drawing = false, last = null;
  function resize(){ var r = cv.getBoundingClientRect(); cv.width = r.width; cv.height = r.height; }
  resize();
  function pos(e){ var r = cv.getBoundingClientRect();
    var p = e.touches ? e.touches[0] : e;
    return {x: p.clientX - r.left, y: p.clientY - r.top}; }
  function start(e){ drawing = true; last = pos(e); e.preventDefault(); }
  function move(e){ if(!drawing) return; var p = pos(e);
    ctx.strokeStyle = '#0B1F2A'; ctx.lineWidth = 2; ctx.lineCap = 'round';
    ctx.beginPath(); ctx.moveTo(last.x, last.y); ctx.lineTo(p.x, p.y); ctx.stroke();
    last = p; e.preventDefault(); }
  function end(){ drawing = false;
    document.getElementById(cv.dataset.target).value = cv.toDataURL('image/png'); }
  cv.addEventListener('mousedown', start); cv.addEventListener('mousemove', move); cv.addEventListener('mouseup', end);
  cv.addEventListener('touchstart', start); cv.addEventListener('touchmove', move); cv.addEventListener('touchend', end);
});
document.querySelectorAll('[data-clear]').forEach(function(btn){
  btn.addEventListener('click', function(){
    var cv = document.getElementById(btn.dataset.clear);
    cv.getContext('2d').clearRect(0, 0, cv.width, cv.height);
    document.getElementById(cv.dataset.target).value = '';
  });
});
"""


def render_form_html(link, schema: list, token_plain: str, *, error: str = None) -> str:
    """`link` needs: mode, title, intro_text, accent_hex, logo_base64,
    layout_key, theme_variant, tone. `token_plain` is the raw token for the
    submit URL — never the hash, and never read back off `link` itself, so
    this never has to monkey-patch the ORM row with a non-persisted field."""
    title = html.escape(link.title or "Formulaire")
    intro = html.escape(_tone_intro(link.tone, link.intro_text or ""))
    logo_html = f'<img class="logo" src="data:image/png;base64,{link.logo_base64}">' if link.logo_base64 else ""
    err_html = f'<div class="err">{html.escape(error)}</div>' if error else ""
    brand = html.escape(getattr(link, "brand_name", "") or "")
    foot_html = (f"Formulaire de <strong>{brand}</strong> · propulsé par Tablyo" if brand
                 else "Formulaire généré par Tablyo")
    fields_html = "".join(_render_field(c, link.mode) for c in schema)
    turnstile_html = ""
    turnstile_script = ""
    if link.mode == "open" and TURNSTILE_SITE_KEY:
        turnstile_html = f'<div class="cf-turnstile" data-sitekey="{html.escape(TURNSTILE_SITE_KEY)}"></div>'
        turnstile_script = '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>'
    body = f"""
{turnstile_script}
<div class="wrap">
  <div class="header">
    {logo_html}
    <h1>{title}</h1>
    <p>{intro}</p>
  </div>
  <div class="card">
    {err_html}
    <form method="post" action="/f/{token_plain}/submit" enctype="multipart/form-data">
      {fields_html}
      {turnstile_html}
      <button class="submit" type="submit">Envoyer</button>
    </form>
  </div>
  <div class="foot">{foot_html}</div>
</div>
<script>{_SIGNATURE_JS}</script>
"""
    css = _css(link.accent_hex, link.layout_key, link.theme_variant)
    return _PAGE_SHELL.format(title=title, css=css, layout=link.layout_key, theme=link.theme_variant, body=body)


def render_result_html(message: str, *, ok: bool) -> str:
    css = _css("#0E7C86", "classic", "light")
    body = f"""<div class="wrap"><div class="card ok"><h1>{"Merci !" if ok else "Oups"}</h1><p>{html.escape(message)}</p></div></div>"""
    return _PAGE_SHELL.format(title="Tablyo", css=css, layout="classic", theme="light", body=body)


# ─── Invitation e-mail (closed mode) ───

def _email_css(accent_hex: str, dark: bool) -> dict:
    accent = accent_hex if re.match(r"^#[0-9A-Fa-f]{6}$", accent_hex or "") else "#0E7C86"
    return {
        "bg": "#0B1F2A" if dark else "#F3F5F4",
        "card": "#132734" if dark else "#FFFFFF",
        "text": "#F3F5F4" if dark else "#0B1F2A",
        "muted": "#9FB0B8" if dark else "#4A5B66",
        "accent": accent,
    }


def render_invite_email_html(layout_key: str, theme_variant: str, tone: str, *, brand_name: str,
                              brand_color: str, logo_data_uri: str, form_title: str, cta_url: str,
                              expires_at) -> tuple:
    c = _email_css(brand_color, theme_variant == "dark")
    greeting = "Bonjour," if tone == "formal" else "Salut !"
    closing = ("Cordialement,<br>" + html.escape(brand_name)) if tone == "formal" else (html.escape(brand_name) + " 👋")
    logo = f'<img src="{logo_data_uri}" style="max-height:40px;max-width:150px;margin-bottom:16px;">' if logo_data_uri else f'<h2 style="color:{c["accent"]};margin:0 0 16px;">{html.escape(brand_name)}</h2>'
    expires_line = f'<p style="color:{c["muted"]};font-size:12px;">Ce lien est personnel et expire le {expires_at}.</p>' if expires_at else ""
    header_block = (
        f'<div style="background:{c["accent"]};padding:20px;border-radius:14px 14px 0 0;text-align:center;">{logo}</div>'
        if layout_key in ("banner", "bold") else
        f'<div style="padding:4px 0 16px;">{logo}</div>'
    )
    subject = f"{html.escape(form_title)} — {html.escape(brand_name)}"
    html_content = f"""
<div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto;background:{c['card']};color:{c['text']};border:1px solid #e2e8f0;border-radius:14px;overflow:hidden;">
  {header_block}
  <div style="padding:24px;">
    <p>{greeting}</p>
    <p>Vous êtes invité(e) à répondre à : <strong>{html.escape(form_title)}</strong></p>
    <div style="text-align:center;margin:24px 0;">
      <a href="{cta_url}" style="display:inline-block;background:{c['accent']};color:#fff;text-decoration:none;padding:12px 28px;border-radius:10px;font-weight:bold;">Répondre</a>
    </div>
    {expires_line}
    <p style="margin-top:20px;">{closing}</p>
  </div>
</div>
"""
    return subject, html_content
