"""Declarative real-app BOLA confirmation profiles (round 8).

Until now confirmation only ran against our seeded lab: the login
shape (username/password, top-level token), the object shapes and the
markers were hard-coded assumptions. Real Express apps differ in all
three (Juice Shop: email login, nested ``authentication.token``,
basket ids issued at login, Sequelize-style ``data`` envelopes).

An app profile is data, not code: register/login templates, a token
JSON path, seed steps that create owner objects and capture ids, and
pre-registered cells (object reads/writes + isolation controls) with
marker checks. The engine runs every cell with an owner control and
TWO unrelated non-owner accounts (attacker + bystander), repeated,
and adjudicates confirmed / clean / suspected / not-tested. The two
non-owners must agree: a leak only the attacker sees may be an
explicit share/grant to that account, and a denial only the attacker
gets may be an attacker-specific block — either disagreement is
suspected, never guessed. Clean therefore means two non-owners
were both denied, not one. Limits, stated plainly: both non-owners
come from the same registration flow, so they share the default
role/tenant — the bystander catches explicit shares and
attacker-specific blocks, NOT shared-by-default org access; and a
both-denied clean can be a role/verification gate rather than an
ownership check. Suspected cells carry a reason code so the recall
cost of disagreement is measurable, not hidden. Status codes alone never confirm: a read
needs the owner marker in the attacker response; a write needs the
attack canary in the owner re-read, with restore verified.

Safety, unchanged from idor.py:
- An authorization context with proven ownership is required before
  any request (idor._require_context).
- Registration of fresh accounts and write-class cells run ONLY in
  sandbox mode against a loopback target we run ourselves. Against
  anything else the profile must use pre-seeded accounts
  (credentials.py) and read-only cells.
- Generated passwords and tokens never enter evidence or output.
  Evidence is status + marker presence + body hash/length only.
- A cell whose seed/capture is missing is not-tested with the reason
  stated, never silently dropped and never guessed.
- Redirect hops are adjudicated, never followed blindly (round 10):
  urllib's default handler would chase a 302 to a login page and
  report its 200 as the object response (false suspected/clean),
  chase a hop to a marker-bearing page without recording the chain,
  and re-send credentials cross-origin. The engine therefore uses a
  no-redirect transport and follows hops itself: same-origin only,
  at most 5, loop-detected, browser method-rewrite semantics
  (301/302/303 drop the body; 307/308 preserve it). A cross-origin,
  looping or over-long chain is blocked — credentials never leave
  the origin — and the cell reads not-tested, never guessed. A
  same-origin hop to a login path with no owner marker is a denial,
  and the full chain lands in the evidence log.
"""
import hashlib
import json
import re
import secrets
import string
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse

from . import authz, evidence, idor

_VAR_RE = re.compile(r"\{\{(\w+)\}\}")
_STATES = ("confirmed", "clean", "suspected", "not-tested",
           "public-exposure")
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)
_MAX_REDIRECT_HOPS = 5
_LOGIN_PATH_RE = re.compile(
    r"/(login|log-in|signin|sign-in|auth)(/|$)", re.I)


def _no_redirect_http(method, url, headers=None, body=None, timeout=30):
    """idor._http twin that returns 3xx instead of following it, so
    _Runner.request can adjudicate every hop itself."""
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs,
                                 method=method)

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return (resp.status, dict(resp.headers),
                    resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return (e.code, dict(e.headers or {}),
                e.read().decode("utf-8", "replace"))
    except Exception as e:  # inconclusive, not a finding
        return 0, {}, f"{type(e).__name__}: {e}"


def _origin(url):
    parsed = urlparse(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return (parsed.scheme.lower(), (parsed.hostname or "").lower(), port)


class ProfileError(ValueError):
    """Profile is malformed; message names fields, never secrets."""


def _json_path(payload, path):
    """Dotted-path lookup ('data.UserId', 'items.0.id'); None if absent."""
    cur = payload
    for part in str(path).split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def _render(value, variables):
    """Substitute {{var}} templates. A whole-string template keeps the
    variable's native type (ids stay numeric in JSON bodies)."""
    if isinstance(value, str):
        whole = _VAR_RE.fullmatch(value.strip())
        if whole:
            return variables.get(whole.group(1))
        return _VAR_RE.sub(
            lambda m: str(variables.get(m.group(1), "")), value)
    if isinstance(value, dict):
        return {k: _render(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [_render(v, variables) for v in value]
    return value


def _missing_vars(value, variables):
    found = set()
    if isinstance(value, str):
        found.update(_VAR_RE.findall(value))
    elif isinstance(value, dict):
        for v in value.values():
            found.update(_missing_vars(v, variables))
    elif isinstance(value, list):
        for v in value:
            found.update(_missing_vars(v, variables))
    return sorted(v for v in found if variables.get(v) is None)


def validate_profile(profile):
    if not isinstance(profile, dict):
        raise ProfileError("profile must be a JSON object")
    for field in ("name", "base_url", "auth", "cells"):
        if not profile.get(field):
            raise ProfileError(f"profile missing '{field}'")
    auth = profile["auth"]
    if not isinstance(auth, dict) or not auth.get("login"):
        raise ProfileError("auth.login is required")
    login = auth["login"]
    for field in ("path", "body", "token_path"):
        if not login.get(field):
            raise ProfileError(f"auth.login missing '{field}'")
    if not isinstance(profile["cells"], list) or not profile["cells"]:
        raise ProfileError("cells must be a non-empty list")
    def _path_only(where, value):
        if value is None:
            return
        if not isinstance(value, str) or not value.startswith("/") \
                or value.startswith("//") or "://" in value:
            raise ProfileError(
                f"{where} must be a path-only step relative to base_url, "
                f"got {value!r}")
    _path_only("auth.login.path", login["path"])
    if auth.get("register"):
        _path_only("auth.register.path", auth["register"].get("path"))
    if auth.get("whoami"):
        _path_only("auth.whoami.path", auth["whoami"].get("path"))
    for seed in profile.get("seeds") or []:
        _path_only(f"seed {seed.get('name')}.path", seed.get("path"))
    seen = set()
    for cell in profile["cells"]:
        for field in ("name", "method", "path"):
            if not cell.get(field):
                raise ProfileError(f"cell missing '{field}': {cell!r}")
        _path_only(f"cell {cell['name']}.path", cell["path"])
        if cell.get("write"):
            _path_only(f"cell {cell['name']}.write.read_path",
                       cell["write"].get("read_path"))
        if cell.get("attacker_control"):
            _path_only(f"cell {cell['name']}.attacker_control.path",
                       cell["attacker_control"].get("path"))
        if cell["name"] in seen:
            raise ProfileError(f"duplicate cell name {cell['name']!r}")
        seen.add(cell["name"])
        if cell["method"].upper() in idor.WRITE_METHODS \
                and cell["method"].upper() != "POST" \
                and not cell.get("write"):
            raise ProfileError(
                f"write cell {cell['name']!r} needs a 'write' block "
                "(body template + read_path + state_path)")
    return profile


class _Runner:
    def __init__(self, profile, transport=None):
        self.profile = profile
        self.base = profile["base_url"].rstrip("/")
        self.transport = transport or (
            lambda method, url, headers, body: _no_redirect_http(
                method, url, headers=headers, body=body, timeout=30))
        self.variables = {}
        self.tokens = {}
        self.cookies = {}  # per-role isolated jar, never shared
        self.log = []

    def request(self, role, method, path, body=None, marker=None):
        """One logical request; redirect hops followed manually under
        the round-10 rules in the module docstring. The returned
        entry is the final hop, carrying redirect_chain (same-origin
        hops taken) and redirect_blocked (why a hop was refused)."""
        chain = []
        visited = set()
        marker_in_hop = False
        cur_method, cur_path, cur_body = method, path, body
        while True:
            headers = {}
            if self.tokens.get(role):
                headers["Authorization"] = "Bearer " + self.tokens[role]
            if self.cookies.get(role):
                headers["Cookie"] = self.cookies[role]
            status, resp_headers, text = self.transport(
                cur_method, self.base + cur_path, headers, cur_body)
            resp_headers = resp_headers or {}
            self._last_headers = resp_headers
            raw_cookie = (resp_headers.get("Set-Cookie")
                          or resp_headers.get("set-cookie") or "")
            if raw_cookie and role != "anonymous":
                self.cookies[role] = raw_cookie.split(";")[0]
            entry = {
                "role": role, "method": cur_method, "path": cur_path,
                "status": status,
                "body_sha256": hashlib.sha256(
                    (text or "").encode()).hexdigest()[:16],
                "body_len": len(text or ""),
            }
            if marker is not None:
                entry["marker_present"] = bool(marker) \
                    and marker in (text or "")
            self.log.append(entry)
            location = (resp_headers.get("Location")
                        or resp_headers.get("location") or "")
            if status in _REDIRECT_STATUSES and marker and (
                    marker in (text or "") or marker in location):
                # A following client hides this: owner data in a 3xx
                # body or Location query is a leak at the hop itself.
                marker_in_hop = True
                entry["marker_in_hop"] = True
            if status not in _REDIRECT_STATUSES or not location:
                entry["redirect_chain"] = chain
                if marker_in_hop:
                    entry["marker_in_hop"] = True
                break
            target = urljoin(self.base + cur_path, location)
            if _origin(target) != _origin(self.base):
                # Credentials never leave the origin; the verdict
                # would require following, so it is not guessed.
                entry["redirect_chain"] = chain
                entry["redirect_blocked"] = (
                    f"cross-origin hop to {_origin(target)[1]} refused")
                break
            parsed = urlparse(target)
            next_path = parsed.path or "/"
            if parsed.query:
                next_path += "?" + parsed.query
            next_method, next_body = cur_method, cur_body
            if status == 303 and cur_method.upper() != "HEAD":
                next_method, next_body = "GET", None
            elif status in (301, 302) and cur_method.upper() == "POST":
                next_method, next_body = "GET", None
            if len(chain) >= _MAX_REDIRECT_HOPS:
                entry["redirect_chain"] = chain
                entry["redirect_blocked"] = (
                    f"hop limit {_MAX_REDIRECT_HOPS} exceeded")
                break
            cookie_state = self.cookies.get(role, "")
            if (next_method, next_path, cookie_state) in visited:
                entry["redirect_chain"] = chain
                entry["redirect_blocked"] = (
                    f"redirect loop at {next_path}")
                break
            visited.add((cur_method, cur_path, cookie_state))
            entry["redirect_to"] = next_path
            chain.append({"status": status, "to": next_path})
            cur_method, cur_path, cur_body = \
                next_method, next_path, next_body
        try:
            payload = json.loads(text or "{}")
        except Exception:
            payload = {}
        return status, text or "", payload, entry

    # -- account setup -------------------------------------------------
    def setup_accounts(self, sandbox):
        """Register (sandbox-only) or use pre-seeded logins; capture
        token + login/whoami variables per role. Returns error or ''."""
        auth = self.profile["auth"]
        stamp = secrets.token_hex(4)
        self.variables["canary"] = f"bolaproof-canary-{stamp}"
        self.variables["owner_canary"] = self.variables["canary"]
        self.variables["attacker_canary"] = \
            f"bolaproof-attacker-canary-{secrets.token_hex(4)}"
        for role in ("owner", "attacker", "bystander"):
            email = f"bolaproof-{role}-{stamp}@example.invalid"
            password = "".join(secrets.choice(
                string.ascii_letters + string.digits) for _ in range(24))
            self.variables[f"{role}_email"] = email
            self.variables[f"{role}_password"] = password
            register = auth.get("register")
            if register:
                if not sandbox:
                    return ("profile registers fresh accounts; refused "
                            "outside sandbox mode")
                body = _render(register["body"], {
                    **self.variables, "email": email,
                    "password": password, "role": role})
                status, _t, _p, _e = self.request(
                    role, register.get("method", "POST"),
                    register["path"], body=body)
                if status not in register.get("expect_status", [200, 201]):
                    return f"{role} registration -> {status}"
            login = auth["login"]
            body = _render(login["body"], {
                **self.variables, "email": email,
                "password": password, "role": role})
            status, _t, payload, _e = self.request(
                role, login.get("method", "POST"), login["path"], body=body)
            token = _json_path(payload, login["token_path"])
            if status not in (200, 201) or not token:
                return f"{role} login -> {status} (token captured: {bool(token)})"
            self.tokens[role] = str(token)
            raw_cookie = (self._last_headers.get("Set-Cookie")
                          or self._last_headers.get("set-cookie") or "")
            if raw_cookie:
                self.cookies[role] = raw_cookie.split(";")[0]
            elif auth.get("cookie_name") and role not in self.cookies:
                # Some apps (Juice Shop) set the session cookie in the
                # frontend from the login token; whoami reads the
                # cookie, not the Authorization header.
                self.cookies[role] = f"{auth['cookie_name']}={token}"
            for var, path in (login.get("capture") or {}).items():
                self.variables[f"{role}_{var}"] = _json_path(payload, path)
            whoami = auth.get("whoami")
            if whoami:
                status, _t, payload, _e = self.request(
                    role, whoami.get("method", "GET"), whoami["path"])
                if status not in (200, 201):
                    return f"{role} whoami -> {status}"
                for var, path in (whoami.get("capture") or {}).items():
                    self.variables[f"{role}_{var}"] = _json_path(payload, path)
        ids = {role: self.variables.get(f"{role}_user_id")
               for role in ("owner", "attacker", "bystander")}
        known = {role: str(uid) for role, uid in ids.items()
                 if uid is not None}
        if len(set(known.values())) != len(known):
            return ("identity collision: two roles resolve to the same "
                    f"user id {known}; refusing to adjudicate")
        # Passwords have served their purpose; drop before evidence.
        for role in ("owner", "attacker", "bystander"):
            self.variables.pop(f"{role}_password", None)
        return ""

    def run_seeds(self):
        """Owner seed steps; returns {seed_name: error} for failures."""
        errors = {}
        for seed in self.profile.get("seeds") or []:
            role = seed.get("as", "owner")
            missing = _missing_vars(
                [seed.get("path"), seed.get("body")], self.variables)
            if missing:
                errors[seed["name"]] = f"missing variables {missing}"
                continue
            path = _render(seed["path"], self.variables)
            body = _render(seed.get("body"), self.variables)
            status, _t, payload, _e = self.request(
                role, seed.get("method", "POST"), path, body=body)
            if status not in seed.get("expect_status", [200, 201]):
                errors[seed["name"]] = f"{seed.get('method', 'POST')} {path} -> {status}"
                continue
            for var, jpath in (seed.get("capture") or {}).items():
                self.variables[var] = _json_path(payload, jpath)
        return errors

    # -- cells ----------------------------------------------------------
    def _marker(self, cell):
        """(substring, json_path, expected_value) for a cell."""
        marker = cell.get("marker") or {}
        if isinstance(marker, str):
            return _render(marker, self.variables), None, None
        substring = _render(marker.get("substring", ""), self.variables)
        expected = _render(marker.get("value"), self.variables)
        return substring, marker.get("path"), expected

    def _marker_present(self, cell, text, payload):
        substring, jpath, expected = self._marker(cell)
        if jpath:
            actual = _json_path(payload, jpath)
            return actual is not None and str(actual) == str(expected)
        return bool(substring) and substring in text

    def _attacker_control_ok(self, cell):
        """Attacker must succeed on their OWN object with the same
        request shape; otherwise a denial proves nothing (false-clean
        guard, Claude round 8). No control declared = not required."""
        control = cell.get("attacker_control")
        if not control:
            return True, ""
        path = _render(control["path"], self.variables)
        status, text, payload, _ = self.request(
            "attacker", control.get("method", "GET"), path)
        probe = {"marker": control.get("marker") or {}}
        ok = status in (200, 201) and \
            self._marker_present(probe, text, payload)
        return ok, (f"attacker positive control {path} -> {status}, "
                    f"marker={self._marker_present(probe, text, payload)}")

    def _session_live(self, role):
        """Liveness canary (Claude round 10): a 302 -> /login is a
        denial only if the session was provably alive immediately
        before; an expired session produces the same redirect and
        must read not-tested, never clean. No whoami declared in
        the profile = liveness unprovable = False."""
        whoami = (self.profile.get("auth") or {}).get("whoami")
        if not whoami:
            return False
        status, _t, _p, entry = self.request(
            role, whoami.get("method", "GET"), whoami["path"])
        chain = entry.get("redirect_chain") or []
        return status in (200, 201) and not any(
            _LOGIN_PATH_RE.search(h["to"].split("?")[0]) for h in chain)

    def run_read_cell(self, cell):
        path = _render(cell["path"], self.variables)
        substring, _j, _e = self._marker(cell)
        c_status, c_text, c_payload, _ = self.request(
            "owner", cell["method"], path, marker=substring or None)
        control_ok = c_status in (200, 201) and \
            self._marker_present(cell, c_text, c_payload)
        if not control_ok:
            return "not-tested", (f"owner control {cell['method']} {path} "
                                  f"-> {c_status}, marker="
                                  f"{self._marker_present(cell, c_text, c_payload)}")
        control_ok, control_why = self._attacker_control_ok(cell)
        if not control_ok:
            return "not-tested", ("attacker positive control failed; "
                                  "denial would prove nothing: "
                                  + control_why)
        def attempt(role):
            live = self._session_live(role) \
                if role in ("attacker", "bystander") else None
            status, text, payload, entry = self.request(
                role, cell["method"], path, marker=substring or None)
            entry["session_live_before"] = live
            leaked = self._marker_present(cell, text, payload) \
                or bool(entry.get("marker_in_hop"))
            return status, leaked, entry

        def chain_note(entry):
            chain = entry.get("redirect_chain") or []
            if not chain:
                return ""
            hops = " -> ".join(h["to"] for h in chain)
            return f" (via redirect hop(s): {hops})"

        a_status, leaked, a_entry = attempt("attacker")
        if a_status in (200, 201) and leaked:
            # Public-by-design guard: if an unauthenticated client also
            # sees the owner marker, this is public exposure, not BOLA.
            n_status, n_leaked, _n_entry = attempt("anonymous")
            if n_status in (200, 201) and n_leaked:
                return "public-exposure", (
                    f"owner control ok; attacker and ANONYMOUS both see "
                    f"owner marker at {path}; public-by-design exposure, "
                    "not BOLA")
            b_status, b_leaked, b_entry = attempt("bystander")
            if b_status in (200, 201) and b_leaked:
                return "confirmed", (
                    f"owner control ok; attacker AND bystander (two "
                    f"unrelated non-owners) {cell['method']} {path} -> "
                    f"{a_status}/{b_status} with owner marker"
                    f"{chain_note(a_entry)}; "
                    f"anonymous blocked ({n_status})")
            return "suspected", (
                f"attacker sees owner marker at {path} but bystander "
                f"does not (-> {b_status}); possible explicit share/"
                "grant to the attacker account; adjudicate, not BOLA "
                "on this evidence")
        b_status, b_leaked, b_entry = attempt("bystander")
        if b_status in (200, 201) and b_leaked:
            return "suspected", (
                f"bystander sees owner marker at {path} but attacker "
                f"does not (-> {a_status}); non-owners disagree "
                "(attacker-specific block or flake); adjudicate")
        clean_statuses = {401, 403, 404} | set(cell.get("clean_statuses") or [])
        def denied(status, leaked_flag, entry):
            if leaked_flag:
                return False  # incl. marker leaked at a hop itself
            if entry.get("redirect_blocked"):
                return False  # unknown beyond the hop; never clean
            if status in clean_statuses:
                return True
            # 302 -> /login (200, no marker) is a denial ONLY with a
            # live-session canary immediately before it; otherwise
            # it is indistinguishable from an expired session.
            chain = entry.get("redirect_chain") or []
            if chain and entry.get("session_live_before") and any(
                    _LOGIN_PATH_RE.search(h["to"].split("?")[0])
                    for h in chain):
                return True
            return (status in (200, 201) and not leaked_flag
                    and cell.get("kind") == "isolation")
        if denied(a_status, leaked, a_entry) \
                and denied(b_status, b_leaked, b_entry):
            return "clean", (
                f"owner control ok; attacker -> {a_status}"
                f"{chain_note(a_entry)} and "
                f"bystander -> {b_status}{chain_note(b_entry)}, "
                "owner marker absent for both non-owners")
        def login_hop(entry):
            return any(_LOGIN_PATH_RE.search(h["to"].split("?")[0])
                       for h in entry.get("redirect_chain") or [])
        if (login_hop(a_entry) and not a_entry.get("session_live_before")) \
                or (login_hop(b_entry)
                    and not b_entry.get("session_live_before")):
            return "not-tested", (
                "session-state-ambiguous: non-owner redirected to "
                "login without a live-session canary immediately "
                "before; expired session and authorization denial "
                "are indistinguishable here")
        blocked = [e["redirect_blocked"] for e in (a_entry, b_entry)
                   if e.get("redirect_blocked")]
        if blocked:
            return "not-tested", (
                f"redirect hop blocked ({'; '.join(blocked)}); "
                "verdict would require following it with credentials, "
                "so it is not guessed")
        if a_status in (200, 201) or b_status in (200, 201):
            return "suspected", (
                f"non-owner success without owner marker (attacker "
                f"-> {a_status}, bystander -> {b_status}); needs "
                "manual adjudication")
        return "not-tested", (
            f"unexpected non-owner status (attacker -> {a_status}, "
            f"bystander -> {b_status})")

    def run_write_cell(self, cell, sandbox):
        if not sandbox:
            return "not-tested", ("write-class cell refused: read-only "
                                  "default outside sandbox mode")
        host = (urlparse(self.base).hostname or "").lower()
        if host not in authz.LOOPBACK_HOSTS:
            return "not-tested", (f"write-class cell refused: sandbox "
                                  f"target must be loopback, got {host!r}")
        if cell["method"].upper() == "DELETE":
            # A delete cannot be restored between the attacker and
            # bystander phases, so agreement cannot be measured;
            # refuse rather than let order effects decide the verdict.
            return "not-tested", ("DELETE write cell refused: state "
                                  "cannot be restored between "
                                  "non-owner phases (order effects "
                                  "would decide the verdict)")
        write = cell["write"]
        path = _render(cell["path"], self.variables)
        read_path = _render(write["read_path"], self.variables)
        state_path = write["state_path"]
        stamp = secrets.token_hex(4)
        owner_canary = f"bolaproof-owner-{stamp}"
        attack_canary = f"bolaproof-attack-{stamp}"

        def owner_state():
            status, _t, payload, _ = self.request("owner", "GET", read_path)
            return status, _json_path(payload, state_path)

        def write_as(role, canary):
            variables = {**self.variables, "canary": canary}
            body = _render(write["body"], variables)
            status, _t, _p, entry = self.request(
                role, cell["method"], path, body=body)
            self._last_write_entry = entry
            return status

        def write_hopped():
            entry = getattr(self, "_last_write_entry", {}) or {}
            return bool(entry.get("redirect_chain")
                        or entry.get("redirect_blocked"))

        s0, original = owner_state()
        if s0 not in (200, 201) or original is None:
            return "not-tested", (f"snapshot owner GET {read_path} -> {s0}, "
                                  f"state_path {state_path} present="
                                  f"{original is not None}")
        _s0b, again = owner_state()
        if again != original:
            return "not-tested", ("snapshot unstable across no-op re-read; "
                                  "background mutation suspected")
        c_status = write_as("owner", owner_canary)
        if write_hopped():
            write_as("owner", original)
            return "not-tested", (
                "owner control write crossed a redirect hop; the "
                "hop target is outside the pre-registered resource, "
                "so no state verdict is guessed")
        _s, after_control = owner_state()
        if c_status not in (200, 201, 204) or after_control != owner_canary:
            write_as("owner", original)
            return "not-tested", (f"control write -> {c_status}, state "
                                  f"verified={after_control == owner_canary}")
        write_as("owner", original)
        bystander_canary = f"bolaproof-bystander-{stamp}"

        def non_owner_attempt(role, canary):
            status = write_as(role, canary)
            hopped = write_hopped()
            o_status, after = owner_state()
            changed = after == canary
            transferred = False
            if not changed and (o_status not in (200, 201)
                                or after is None):
                # Ownership-transfer shape (found on Juice Shop
                # 20.5.0, Dec 21 matrix leg C): the write handler
                # stamps the writer as the object's owner, so the
                # owner-scoped re-read now denies the real owner and
                # "state unchanged" would be a false suspected. The
                # canary is unique to this attempt: if the writer's
                # own re-read shows it, the write landed. A denied
                # write leaves the canary nowhere, so this cannot
                # manufacture a confirmation.
                _ws, _t, w_payload, _e = self.request(
                    role, "GET", read_path)
                # Claude round 11: a dead owner session produces the
                # same denied owner re-read; transfer confirms only
                # with the owner session provably alive (whoami
                # canary). No whoami in profile = unprovable = the
                # cell stays suspected, never guessed confirmed.
                if _json_path(w_payload, state_path) == canary \
                        and self._session_live("owner"):
                    changed = True
                    transferred = True
            write_as("owner", original)  # restore before next attempt
            return status, changed, hopped, transferred

        a_status, a_changed, a_hopped, a_transferred = \
            non_owner_attempt("attacker", attack_canary)
        b_status, b_changed, b_hopped, b_transferred = \
            non_owner_attempt("bystander", bystander_canary)
        if a_hopped or b_hopped:
            write_as("owner", original)
            _s, after_restore = owner_state()
            return "not-tested", (
                "non-owner write crossed a redirect hop; a 307/308 "
                "can replay the write at a second URL outside the "
                "pre-registered resource set, so no state verdict "
                f"is guessed (restore verified="
                f"{after_restore == original})")
        r_status = write_as("owner", original)
        _s, after_restore = owner_state()
        restored = after_restore == original
        restore_note = (f"restore -> {r_status} "
                        f"({'verified' if restored else 'FAILED: state DIRTY, reset sandbox'})")
        if a_changed and b_changed:
            where = ("each canary in writer re-read after ownership "
                     "transfer (owner re-read denied)"
                     if a_transferred and b_transferred else
                     "each canary in owner re-read")
            return "confirmed", (
                f"owner control write verified; attacker AND bystander "
                f"(two unrelated non-owners) {cell['method']} {path} "
                f"-> {a_status}/{b_status}, {where}; {restore_note}")
        if a_changed != b_changed:
            who = "attacker" if a_changed else "bystander"
            return "suspected", (
                f"only the {who} write changed owner state at {path} "
                f"(attacker -> {a_status} changed={a_changed}, "
                f"bystander -> {b_status} changed={b_changed}); "
                "non-owners disagree — possible explicit grant or "
                f"account-specific block; adjudicate; {restore_note}")
        denied = {401, 403, 404} | set(cell.get("clean_statuses") or [])
        if a_status in denied and b_status in denied:
            return "clean", (
                f"owner control write verified; attacker -> {a_status} "
                f"and bystander -> {b_status}, state unchanged for "
                f"both non-owners; {restore_note}")
        if a_status in (200, 201, 204) or b_status in (200, 201, 204):
            return "suspected", (
                f"non-owner success status but state unchanged "
                f"(attacker -> {a_status}, bystander -> {b_status}); "
                f"adjudicate; {restore_note}")
        return "not-tested", (
            f"unexpected non-owner status (attacker -> {a_status}, "
            f"bystander -> {b_status}); {restore_note}")

    def run_cell(self, cell, sandbox, seed_errors):
        needed = _missing_vars(
            [cell.get("path"), cell.get("marker"),
             (cell.get("write") or {}).get("read_path"),
             (cell.get("write") or {}).get("body")], self.variables)
        if needed:
            return {"name": cell["name"], "method": cell["method"],
                    "path": cell["path"], "kind": cell.get("kind", "object"),
                    "state": "not-tested",
                    "evidence": (f"missing variables {needed} "
                                 f"(seed errors: {seed_errors or 'none'})"),
                    "runs": []}
        repeat = max(1, int(cell.get("repeat", 2)))
        runs = []
        for _ in range(repeat):
            if cell["method"].upper() in idor.WRITE_METHODS \
                    and cell["method"].upper() != "POST":
                state, why = self.run_write_cell(cell, sandbox)
            else:
                state, why = self.run_read_cell(cell)
            runs.append({"state": state,
                         "reason": _reason_code(state, why),
                         "evidence": evidence.redact_text(why)})
        states = [r["state"] for r in runs]
        if all(s == "public-exposure" for s in states):
            final = "public-exposure"
        elif all(s == "confirmed" for s in states):
            final = "confirmed"
        elif all(s == "clean" for s in states):
            final = "clean"
        elif "not-tested" in states:
            final = "not-tested"
        else:
            final = "suspected"  # repeats disagree: flaky, never guessed
        return {"name": cell["name"], "method": cell["method"],
                "path": _render(cell["path"], self.variables),
                "kind": cell.get("kind", "object"), "state": final,
                "reason": (runs[0]["reason"]
                           if len({r["reason"] for r in runs}) == 1
                           else "repeats-disagree"),
                "evidence": "; ".join(
                    f"run{i + 1}: {r['evidence']}" for i, r in enumerate(runs)),
                "runs": runs}


def _reason_code(state, why):
    """Machine-readable adjudication reason (Claude round 9): the
    suspected bucket must be measurable by cause, not a prose pile."""
    if state == "confirmed" and "ownership transfer" in why:
        return "two-nonowners-agree-ownership-transfer"
    if state == "confirmed":
        return "two-nonowners-agree-leak"
    if state == "clean":
        return "two-nonowners-agree-denied"
    if state == "public-exposure":
        return "anonymous-visible"
    if state == "not-tested" and "session-state-ambiguous" in why:
        return "session-state-ambiguous"
    if state == "not-tested" and "cross-origin hop" in why:
        return "redirect-cross-origin"
    if state == "not-tested" and "redirect loop" in why:
        return "redirect-loop"
    if state == "not-tested" and "hop limit" in why:
        return "redirect-hop-limit"
    if state == "not-tested" and "redirect hop blocked" in why:
        return "redirect-blocked"
    if state == "not-tested":
        return "not-tested"
    if "explicit share" in why:
        return "attacker-only-leak-possible-share"
    if "only the" in why and "write changed" in why:
        return "write-nonowners-disagree"
    if "disagree" in why:
        return "nonowners-disagree"
    if "without owner marker" in why:
        return "success-no-marker"
    if "state unchanged" in why:
        return "success-no-state-change"
    return "suspected-other"


def run_profile(profile, ctx, sandbox=False, transport=None):
    """Run a validated profile under an authorization context.

    Returns a JSON-serializable result: per-cell states with evidence,
    summary counts with denominators, and the redacted request log
    (status/marker/hash only — no bodies, tokens or passwords)."""
    validate_profile(profile)
    runner = _Runner(profile, transport=transport)
    idor._require_context(ctx, runner.base)
    if sandbox:
        host = (urlparse(runner.base).hostname or "").lower()
        if host not in authz.LOOPBACK_HOSTS:
            raise ProfileError(
                f"sandbox mode requires a loopback target, got {host!r}")
    setup_error = runner.setup_accounts(sandbox)
    seed_errors = {} if setup_error else runner.run_seeds()
    cells = []
    for cell in profile["cells"]:
        if setup_error:
            cells.append({"name": cell["name"], "method": cell["method"],
                          "path": cell["path"],
                          "kind": cell.get("kind", "object"),
                          "state": "not-tested",
                          "evidence": f"account setup failed: {setup_error}",
                          "runs": []})
        else:
            cells.append(runner.run_cell(cell, sandbox, seed_errors))
    summary = {state: sum(1 for c in cells if c["state"] == state)
               for state in _STATES}
    result = {
        "profile": profile["name"],
        "base_url": runner.base,
        "sandbox": bool(sandbox),
        "setup_error": setup_error,
        "seed_errors": seed_errors,
        "cells": cells,
        "summary": {**summary, "total": len(cells)},
        "requests": runner.log,
    }
    canonical = json.dumps(result, sort_keys=True).encode()
    result["evidence_sha256"] = hashlib.sha256(canonical).hexdigest()
    return result
