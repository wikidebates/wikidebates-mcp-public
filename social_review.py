"""Independent, owner-authenticated browser confirmation.

Internal WSGI review view only; never mount this unwrapped view publicly.
The standalone social_review_oidc.create_authenticated_app wrapper performs
independent Auth0 login and injects trusted REMOTE_USER / AUTH_TYPE internally.
MCP is only able to create a review request; neither a URL nor a digest is an
authorization credential. No network calls, credentials or provider publishing
are exposed by this app.
"""
import base64
from datetime import datetime, timezone
import hashlib
import hmac
from html import escape
import json
from pathlib import Path
import re
from urllib.parse import parse_qsl
from zoneinfo import ZoneInfo

from social_private import read_private
from social_publication import Queue, HEX32, HEX64, _check, _digest

ORIGIN = re.compile(r"https://[a-z0-9](?:[a-z0-9-]{0,62})(?:\.[a-z0-9](?:[a-z0-9-]{0,62}))+\Z")
PATH = re.compile(r"/review/([a-f0-9]{32})\Z")
HEADERS = [
    ("Content-Type", "text/html; charset=utf-8"),
    ("Cache-Control", "no-store, private, max-age=0"),
    ("Pragma", "no-cache"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Content-Security-Policy", "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
]


def _strict_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def review_configuration(directory):
    cfg = json.loads(read_private(directory / "social-review.local.json"), object_pairs_hook=_strict_pairs)
    fields = {"version", "enabled", "origin", "subject_sha256", "csrf_key", "timezone"}
    if (not isinstance(cfg, dict) or set(cfg) != fields or type(cfg["version"]) is not int
            or cfg["version"] != 1 or cfg["enabled"] is not True):
        raise ValueError("review disabled")
    _check(cfg["origin"], ORIGIN, "review origin")
    _check(cfg["subject_sha256"], HEX64, "review subject")
    _check(cfg["csrf_key"], HEX64, "CSRF key")
    if len(set(cfg["csrf_key"])) < 8:
        raise ValueError("invalid CSRF key")
    if len(cfg["origin"]) > 253 or not isinstance(cfg["timezone"], str) or len(cfg["timezone"]) > 100:
        raise ValueError("invalid review profile")
    ZoneInfo(cfg["timezone"])
    return cfg


def profile_digest(cfg, review):
    # Bind visible account, cost, activation, timezone and owner to the request.
    return _digest({"version": 1, "publication": cfg, "review": {
        k: review[k] for k in ("enabled", "origin", "subject_sha256", "timezone")}})


def configured_browser_review(directory):
    # No link until both profiles are explicitly enabled and the standalone
    # Auth0 code/dependencies are loadable. Avoid making JWT a dependency of
    # the queue, scheduler or X-only functions.
    from social_review_oidc import auth_configuration
    review = review_configuration(directory)
    auth_configuration(directory, review)
    return review


def request_link(directory, cfg, adapter, queue, review_id, ids):
    review = configured_browser_review(directory)
    receipt = queue.request_review(cfg["owner"], adapter, review_id, ids, profile_digest(cfg, review))
    return receipt | {"review_url": review["origin"] + "/review/" + review_id}


def csrf(review, receipt, config_digest):
    message = _digest({"purpose": "social-owner-confirm-v1", "subject": review["subject_sha256"],
                       "request": receipt["id"], "digest": receipt["approval_digest"],
                       "profile": config_digest, "expires": receipt["expires_at"]})
    return hmac.new(bytes.fromhex(review["csrf_key"]), message.encode("ascii"), hashlib.sha256).hexdigest()


def document(title, main):
    return ("<!doctype html><html lang='fr'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>" + escape(title) + "</title><style>"
            "body{font:16px/1.5 system-ui,sans-serif;max-width:48rem;margin:auto;padding:1.5rem;color:#17212b;background:#fff}"
            "h1{font-size:1.65rem;line-height:1.2}article{border:1px solid #d5dce2;padding:1rem;margin:1rem 0;border-radius:.5rem}"
            "pre{font:inherit;white-space:pre-wrap;overflow-wrap:anywhere;unicode-bidi:isolate}"
            "button{font:inherit;background:#173c6b;color:white;border:0;border-radius:.4rem;padding:.7rem 1rem}"
            "dt{font-weight:bold}dd{margin:0 0 .6rem}small{overflow-wrap:anywhere}</style></head>"
            "<body><main><h1>" + escape(title) + "</h1>" + main + "</main></body></html>").encode("utf-8")


def usd(value):
    return f"{value // 1000000}.{value % 1000000:06d} USD"


def review_page(receipt, cfg, review, config_digest, images=None):
    zone = ZoneInfo(review["timezone"])
    items = sorted(receipt["items"], key=lambda x: (x["due_at"], x["id"]))
    images = images or {}
    reservation = sum(item.get("image", {}).get("reserve", cfg["reserve_per_attempt_microusd"]) for item in items)
    out = ["<p>Vérifiez chaque publication. La confirmation autorise uniquement les brouillons affichés ci-dessous.</p>",
           "<dl><dt>Compte et réseau</dt><dd>" + escape(items[0]["platform"] + " / " + items[0]["account"])
           + " — identifiant " + escape(items[0]["identity"]) + "</dd>",
           "<dt>Nombre de publications</dt><dd>" + str(len(items)) + "</dd>",
           "<dt>Réservation estimée pour l’ensemble</dt><dd>" + usd(reservation)
           + " (hors différence de facturation réelle)</dd>",
           "<dt>Plafond mensuel du compte</dt><dd>" + usd(cfg["monthly_cap_microusd"]) + "</dd>",
           "<dt>Publication automatique</dt><dd>" + ("Activée" if cfg["enabled"] else "Suspendue") + "</dd></dl>",
           "<p>Les limites mensuelles restent appliquées à chaque tentative. L’approbation ne modifie ni le plafond ni l’activation. Si l’heure prévue est passée depuis moins d’une heure, la publication peut partir dès la confirmation.</p>"]
    for item in items:
        local = datetime.fromtimestamp(item["due_at"], timezone.utc).astimezone(zone).isoformat()
        utc = datetime.fromtimestamp(item["due_at"], timezone.utc).isoformat()
        content = "<article><h2>" + escape(local) + "</h2><p>UTC : " + escape(utc) + "</p><pre dir='auto'>" + escape(item["body"]) + "</pre>"
        if 'image' in item:
            if item['id'] not in images:
                raise ValueError('review image missing')
            info = item['image']
            content += ("<figure><img style='max-width:100%;height:auto' alt='" + escape(info['alt'], quote=True)
                        + "' src='data:image/png;base64," + base64.b64encode(images[item['id']]).decode('ascii')
                        + "'><figcaption>" + escape(info['alt']) + "</figcaption></figure><dl><dt>Image PNG</dt><dd>"
                        + str(info['width']) + " × " + str(info['height']) + " — " + str(info['size']) + " octets</dd>"
                        + "<dt>Empreinte SHA-256</dt><dd><small>" + escape(info['sha256']) + "</small></dd>"
                        + "<dt>Image générée par IA (signalement X)</dt><dd>" + ('Oui' if info['ai'] else 'Non') + "</dd></dl>")
        out.append(content + "</article>")
    out += ["<p>Fuseau : " + escape(review["timezone"]) + ".</p>",
            "<form method='post' action='/review/" + receipt["id"] + "'>",
            "<input type='hidden' name='digest' value='" + receipt["approval_digest"] + "'>",
            "<input type='hidden' name='csrf' value='" + csrf(review, receipt, config_digest) + "'>",
            "<label><input type='checkbox' required name='confirm' value='yes'> "
            "J’ai relu les textes, les images éventuelles, les horaires, le compte et le plafond ci-dessus.</label><p>",
            "<button type='submit'>Autoriser ces " + str(len(items)) + " publications</button></p></form>"]
    return document("Valider la campagne", "".join(out))


def reply(start_response, status, content, *, reviewed_png=False, owner_form=False):
    # Only the independently authenticated single-image response embeds a
    # server-generated data:image/png. All other CSP directives and pages stay
    # unchanged. There are no external image sources or new browser routes.
    # HTML forms submitted under no-referrer emit Origin: null in browsers.
    # Only the authenticated same-origin GET form needs this exception.
    # Same-origin still sends no Referer to X/Auth0 or any other origin.
    # The strict Origin, CSRF, session and immutable review checks stay intact.
    if owner_form and status != "200 OK":
        raise ValueError("owner form must be a successful authenticated response")
    headers = [(key, "same-origin" if owner_form and key == "Referrer-Policy"
                else value + "; img-src data:" if reviewed_png and key == "Content-Security-Policy"
                else value) for key, value in HEADERS]
    start_response(status, headers + [("Content-Length", str(len(content)))])
    return [content]


def fail(start_response, status="403 Forbidden"):
    # Uniform output: no drafts, subjects, auth headers, profile or token disclosure.
    return reply(start_response, status, document("Validation indisponible",
        "<p>La demande ne peut pas être validée. Retournez dans ChatGPT pour vérifier son état ou créer une nouvelle demande.</p>"))


def create_app(directory):
    """WSGI factory. Do not mount without separately verified server-side auth.

    The private host must map a separately authenticated OIDC owner to REMOTE_USER
    and AUTH_TYPE=oidc, and strip client-controlled identity headers. These are
    WSGI server variables, not HTTP_REMOTE_USER or HTTP_AUTH_TYPE. Verify
    expected issuer/client/audience, expiry and subject before setting them.
    """
    directory = Path(directory).absolute()

    def application(environ, start_response):
        queue = None
        try:
            from social_cli import configuration
            review = review_configuration(directory)
            host = review["origin"].removeprefix("https://")
            subject = environ.get("REMOTE_USER")
            if (environ.get("wsgi.url_scheme") != "https" or environ.get("HTTP_HOST") != host
                    or environ.get("SCRIPT_NAME", "") != "" or environ.get("QUERY_STRING", "") != ""
                    or environ.get("AUTH_TYPE") != "oidc" or not isinstance(subject, str)
                    or not 1 <= len(subject) <= 1024
                    or not hmac.compare_digest(hashlib.sha256(subject.encode()).hexdigest(), review["subject_sha256"])):
                return fail(start_response)
            match = PATH.fullmatch(environ.get("PATH_INFO", ""))
            method = environ.get("REQUEST_METHOD")
            if not match or method not in ("GET", "POST"):
                return fail(start_response, "404 Not Found")
            cfg, adapter = configuration(directory)
            config_digest = profile_digest(cfg, review)
            queue = Queue(directory)
            receipt = queue.inspect_review(cfg["owner"], adapter, match[1], config_digest)
            if method == "GET":
                images = {}
                for item in receipt['items']:
                    if 'image' in item:
                        verified = queue.reviewed_image(cfg['owner'], item['id'])
                        if verified is None or verified[2] != item['image']:
                            return fail(start_response)
                        images[item['id']] = verified[1]
                return reply(start_response, "200 OK", review_page(receipt, cfg, review, config_digest, images), reviewed_png=bool(images), owner_form=True)
            if (environ.get("HTTP_ORIGIN") != review["origin"]
                    or environ.get("HTTP_SEC_FETCH_SITE", "same-origin") != "same-origin"
                    or environ.get("CONTENT_TYPE") != "application/x-www-form-urlencoded"):
                return fail(start_response)
            size = environ.get("CONTENT_LENGTH", "")
            if not re.fullmatch(r"[1-9][0-9]{0,2}", size) or int(size) > 512:
                return fail(start_response)
            raw = environ["wsgi.input"].read(int(size))
            if len(raw) != int(size):
                return fail(start_response)
            fields = _strict_pairs(parse_qsl(raw.decode("ascii"), keep_blank_values=True,
                                             strict_parsing=True, max_num_fields=3))
            if (set(fields) != {"digest", "csrf", "confirm"} or fields["confirm"] != "yes"
                    or fields["digest"] != receipt["approval_digest"]
                    or not hmac.compare_digest(fields["csrf"], csrf(review, receipt, config_digest))):
                return fail(start_response)
            # Re-read private activation/identity/cap before committing; the
            # immutable fingerprint closes profile changes since the GET.
            latest_cfg, latest_adapter = configuration(directory)
            latest_review = review_configuration(directory)
            if (profile_digest(latest_cfg, latest_review) != config_digest
                    or latest_review["csrf_key"] != review["csrf_key"]):
                return fail(start_response)
            confirmed = queue.confirm_review(latest_cfg["owner"], latest_adapter, match[1],
                                             fields["digest"], config_digest)
            return reply(start_response, "200 OK", document("Campagne autorisée",
                "<p>" + str(confirmed["count"]) + " publications sont approuvées. "
                "Aucune publication n’est envoyée par cette page. Le planificateur tient compte de vos horaires et limites.</p>"
                "<p>Vous pouvez fermer cette page et revenir dans ChatGPT.</p>"))
        except (ValueError, KeyError, LookupError, TypeError, PermissionError, FileNotFoundError):
            return fail(start_response)
        except Exception:
            return fail(start_response, "503 Service Unavailable")
        finally:
            if queue is not None:
                queue.close()
    return application

