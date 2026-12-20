"""Seeded-recall generator (round 7, pre-registered operators).

Generates deterministic synthetic Express repos, one planted
vulnerable object endpoint each (authed, no ownership check) plus
paired safe controls, across operator axes fixed in
PREREGISTRATION.md BEFORE any run. Measures reader surfacing
(candidate) rate. Synthetic seeded recall only -- never a
real-world recall claim. Local temp dirs, deleted after run.
"""
import itertools, json, os, shutil, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from bolaproof import idor

AUTH_NAMES = ["requireAuth", "verifyJWT", "userChecker", "validateUser",
              "isLoggedIn", "checkJwt", "protect", "authGuard",
              "validate", "ensureSession"]  # last two: expected misses
METHODS = ["get", "put", "delete", "patch"]
LAYOUTS = ["inline", "controller", "router-file"]
RESOURCES = ["orders", "invoices", "notes", "tickets", "files"]


def plant(auth, method, layout, resource):
    handler = ("async (req, res) => { const doc = await "
               "Model.findById(req.params.id); res.json(doc); }")
    if layout == "inline":
        return {"app.js": "const express=require('express');"
                "const app=express();\napp.%s('/%s/:id', %s, %s);\n"
                % (method, resource, auth, handler)}
    if layout == "controller":
        return {"app.js": "const express=require('express');"
                "const app=express();const c=require('./ctrl');\n"
                "app.%s('/%s/:id', %s, c.show);\n"
                % (method, resource, auth),
                "ctrl.js": "exports.show = %s;\n" % handler}
    return {"routes.js": "const router=require('express').Router();\n"
            "router.%s('/%s/:id', %s, %s);\nmodule.exports=router;\n"
            % (method, resource, auth, handler)}


def safe_control(auth, resource):
    return {"app.js": "const express=require('express');"
            "const app=express();\napp.get('/%s/:id', %s, "
            "async (req,res)=>{const doc=await Model.findById(req.params.id);"
            "if(doc.ownerId!==req.user.id)return res.status(403).json({});"
            "res.json(doc);});\n" % (resource, auth)}


def run_case(files):
    d = tempfile.mkdtemp(prefix="seeded-")
    try:
        for name, text in files.items():
            open(os.path.join(d, name), "w").write(text)
        eps = idor.read_express_code(d)
        cands, supp = idor.static_candidates(eps)
        return len(cands), len(supp), len(eps)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main(n=40):
    combos = list(itertools.product(AUTH_NAMES, METHODS, LAYOUTS,
                                    RESOURCES))
    # Deterministic stride sample, pre-registered: every 15th combo.
    sample = combos[::15][:n]
    rows = []
    for auth, method, layout, resource in sample:
        c, s, e = run_case(plant(auth, method, layout, resource))
        rows.append({"auth": auth, "method": method, "layout": layout,
                     "resource": resource, "surfaced": c > 0,
                     "candidates": c, "suppressed": s, "endpoints": e})
    controls = []
    for auth in AUTH_NAMES:
        c, s, e = run_case(safe_control(auth, "orders"))
        controls.append({"auth": auth, "false_candidate": c > 0})
    found = sum(r["surfaced"] for r in rows)
    out = {"n": len(rows), "surfaced": found,
           "seeded_recall": round(found / max(len(rows), 1), 3),
           "misses": [r for r in rows if not r["surfaced"]],
           "controls_false_candidates":
               sum(c["false_candidate"] for c in controls),
           "controls_n": len(controls), "rows": rows}
    print(json.dumps(out, indent=1))
    return out


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 40)
