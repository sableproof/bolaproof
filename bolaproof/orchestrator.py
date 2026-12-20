"""Agent orchestration layer (Dec 14 five-point plan, point 1).

The agent in front of the judges: a planner (deterministic by default,
optionally a model) receives an authorized target, decides which tools
to run and in what order, and explains each step. The hard contract:

- Discovery and confirmation are DETERMINISTIC tools (idor.py). Their
  verdicts are the only verdicts. A planner/model may choose tool
  order and phrase explanations; it can never set, upgrade, or invent
  a security result. Plan validation rejects unknown tools, illegal
  ordering (fix/proof before a confirmed finding), and any plan field
  that tries to carry a verdict.
- Every step is appended to a structured state log (JSON-serializable
  events: seq, phase, tool, rationale, evidence, verdict_source), so
  the run is replayable and the explanation is bound to evidence.
- Explanations pass the same validator as llm.py: references to facts
  not in the tool evidence reject the text and the deterministic
  fallback is used instead.
- Error handling: a tool failure is recorded as a failed step with the
  exception type, dependent steps are skipped (never faked), and the
  final verdict is "inconclusive" unless the deterministic proof
  completed. Success is claimed only when sandbox_proof all_pass.

Scope tonight: the authorized target is the seeded loopback demo app
(demo.py) — no target parameter, same safety shape as `bolaproof demo`.
Wiring this planner to a general authorized staging target is the next
slice; the tool registry below is the seam for it.

Run: python3 -m bolaproof agent-demo [--json]
"""
import json
import os
import shutil
import tempfile
import time

from . import demo as demo_mod
from . import idor
from .llm import validate_llm_output

PITCH = ("BolaProof is an AI-powered security engineer that finds "
         "vulnerabilities, generates fixes, and proves they are fixed.")

# Tool registry: name -> (phase, description). Order constraints are
# enforced in validate_plan; verdicts come only from these tools.
TOOLS = {
    "discover_and_confirm": ("investigate",
                             "Static candidate discovery + two-account "
                             "differential BOLA confirmation with owner "
                             "control and decoy checks."),
    "generate_fix": ("fix",
                     "Deterministic root-cause patch (per-object "
                     "ownership check) with unified diff."),
    "sandbox_proof": ("prove",
                      "5-step proof: attack succeeds on old build, "
                      "fails on fixed build, legitimate owner flow "
                      "works, project tests pass, regression test "
                      "passes."),
}
REQUIRED_ORDER = ["discover_and_confirm", "generate_fix", "sandbox_proof"]
_VERDICT_KEYS = {"verdict", "state", "confirmed", "severity", "score",
                 "finding", "findings", "result"}


class PlanError(ValueError):
    pass


def validate_plan(plan):
    """A plan is a list of {"tool": name, "rationale": str}. Anything
    else — unknown tool, wrong order, verdict smuggling — is rejected
    whole; there is no partial execution of a bad plan."""
    if not isinstance(plan, list) or not plan:
        raise PlanError("plan must be a non-empty list of steps")
    names = []
    for step in plan:
        if not isinstance(step, dict):
            raise PlanError(f"plan step is not an object: {step!r}")
        smuggled = _VERDICT_KEYS & set(step)
        if smuggled:
            raise PlanError(
                f"plan step for {step.get('tool')!r} carries verdict "
                f"field(s) {sorted(smuggled)}; verdicts come only "
                "from deterministic tools")
        tool = step.get("tool")
        if tool not in TOOLS:
            raise PlanError(f"unknown tool {tool!r}; known: "
                            f"{sorted(TOOLS)}")
        names.append(tool)
    if names != REQUIRED_ORDER:
        raise PlanError(
            f"tool order {names} violates required order "
            f"{REQUIRED_ORDER} (no fix or proof before a confirmed "
            "finding; no step skipped)")
    return plan


class DeterministicPlanner:
    """Default planner: fixed, explainable tool sequence. This is what
    runs with no model configured — the demo never depends on a key."""
    name = "deterministic"

    def plan(self, target):
        return [
            {"tool": "discover_and_confirm",
             "rationale": "Map routes, then confirm candidates with "
                          "owner-vs-attacker differential requests; "
                          "status codes alone never confirm."},
            {"tool": "generate_fix",
             "rationale": "Only if a finding is confirmed: generate "
                          "the root-cause ownership-check patch and "
                          "show the diff before applying anything."},
            {"tool": "sandbox_proof",
             "rationale": "Apply the patch in a sandbox copy and "
                          "retest: attacker blocked, owner still "
                          "works, tests green. Proof or it did not "
                          "happen."},
        ]


class ModelPlanner:
    """Adapter for a model client: callable(payload) -> plan JSON text
    or list. The model proposes; validate_plan disposes. A rejected
    plan falls back to the deterministic planner and the rejection is
    logged — the model cannot break or bias the run."""
    name = "model"

    def __init__(self, client):
        self.client = client
        self.rejection = None

    def plan(self, target):
        payload = {
            "task": "Choose the tool sequence to investigate this "
                    "authorized target. You may only order tools and "
                    "give rationales. You must not state findings, "
                    "verdicts, or severities — tools decide those.",
            "target": target,
            "tools": {k: v[1] for k, v in TOOLS.items()},
            "required_order": REQUIRED_ORDER,
            "output": 'JSON list of {"tool": ..., "rationale": ...}',
        }
        try:
            raw = self.client(payload)
            plan = json.loads(raw) if isinstance(raw, str) else raw
            return validate_plan(plan)
        except Exception as exc:  # model error or invalid plan
            self.rejection = f"{type(exc).__name__}: {exc}"
            return DeterministicPlanner().plan(target)


class AgentRun:
    """Structured state + explanation log for one agent run."""

    def __init__(self, planner_name, target):
        self.state = {
            "pitch": PITCH,
            "target": target,
            "planner": planner_name,
            "label": demo_mod.DEMO_LABEL,
            "events": [],
            "verdict": None,          # set only from tool results
            "verdict_source": None,   # always "deterministic-tool"
        }
        self._t0 = time.time()

    def log(self, phase, tool, rationale, evidence=None, status="ok"):
        event = {
            "seq": len(self.state["events"]) + 1,
            "t_s": round(time.time() - self._t0, 2),
            "phase": phase,
            "tool": tool,
            "rationale": rationale,
            "status": status,
            "evidence": evidence or {},
        }
        self.state["events"].append(event)
        return event

    def explain(self, finding, model_client=None):
        """Evidence-bound explanation; model text is validated against
        the finding evidence, rejection -> deterministic fallback."""
        fallback = (f"{finding['title']}: {finding['evidence']} "
                    f"(state={finding['state']}, decided by the "
                    "deterministic confirmation tool).")
        if model_client is None:
            return {"explanation": fallback, "source": "fallback",
                    "rejected": False, "reasons": []}
        try:
            text = model_client({"finding": finding,
                                 "instruction": "Explain only what the "
                                 "evidence shows. Invent nothing."})
        except Exception as exc:
            return {"explanation": fallback, "source": "fallback",
                    "rejected": True,
                    "reasons": [f"model error: {type(exc).__name__}"]}
        ok, reasons = validate_llm_output(
            text, {"title": finding["title"],
                   "evidence": finding["evidence"],
                   "target": finding.get("path", "")})
        if not ok or not (text or "").strip():
            return {"explanation": fallback, "source": "fallback",
                    "rejected": True,
                    "reasons": reasons or ["empty model output"]}
        return {"explanation": text, "source": "model",
                "rejected": False, "reasons": []}


def run_agent_demo(planner=None, explain_client=None, out=None):
    """Point-2 flow, agent-narrated: BOLA app -> investigate with tools
    -> patch + diff -> sandbox apply + retest -> before/after proof.
    Loopback seeded app only; no target parameter by design."""
    print_line = out or print
    planner = planner or DeterministicPlanner()
    target = {"kind": "seeded-loopback-demo",
              "authorization": "our own app, loopback only"}
    run = AgentRun(planner.name, target)
    print_line(PITCH)
    print_line(demo_mod.DEMO_LABEL)
    plan = validate_plan(planner.plan(target))
    if getattr(planner, "rejection", None):
        run.log("plan", None,
                "Model plan rejected; deterministic plan used.",
                {"rejection": planner.rejection}, status="fallback")
        print_line(f"[plan] model plan rejected "
                   f"({planner.rejection}); deterministic plan used")
    run.log("plan", None,
            "Planner chose tool sequence: "
            + " -> ".join(s["tool"] for s in plan),
            {"plan": plan})
    print_line("[plan] " + " -> ".join(s["tool"] for s in plan)
               + f"  (planner: {planner.name})")

    work = tempfile.mkdtemp(prefix="bolaproof-agent-")
    try:
        app_dir = demo_mod.write_demo_app(os.path.join(work, "app"))
        port = demo_mod._free_port()
        link = idor.ProjectLink(repo_path=app_dir,
                                staging_url=f"http://127.0.0.1:{port}")
        ctx = idor.prove_ownership(link, allow_loopback_lab=True)

        # --- tool 1: discover + confirm (deterministic) -------------
        step = plan[0]
        proc, base = idor._run_app(app_dir, port)
        try:
            pool = idor.AccountPool(base)
            alice = pool.add("alice", "alice-lab-pw", "user")
            pool.add("alice2", "alice2-lab-pw", "user")
            bob = pool.add("bob", "bob-lab-pw", "user")
            pool.add("bob2", "bob2-lab-pw", "user")
            pool.add("admin", "admin-lab-pw", "admin")
            pool.add("admin2", "admin2-lab-pw", "admin")
            seeds = {p: {"owner": alice, "attacker": bob,
                         "object_id": oid, "marker": marker}
                     for p, (oid, marker) in demo_mod.SEEDS.items()}
            endpoints, findings = idor.discover_and_confirm(
                ctx, link, pool, seeds)
            decoy_states = {}
            for path, seed in seeds.items():
                if path == "/api/orders/:id":
                    continue
                f = idor.confirm_idor(ctx, pool, path, alice, bob,
                                      seed["object_id"],
                                      seed["marker"])
                decoy_states[path] = f.state
        finally:
            proc.kill(); proc.wait()
        confirmed = [f for f in findings if f.state == "confirmed"]
        _c, suppressed = idor.static_candidates(endpoints)
        evidence = {
            "confirmed": [{"title": f.title, "state": f.state,
                           "evidence": f.evidence} for f in confirmed],
            "decoy_states": decoy_states,
            "decoy_false_confirmations": sum(
                1 for s in decoy_states.values() if s == "confirmed"),
            "suppressed": {f"{e.method} {e.path}": e.suppressed_reason
                           for e in suppressed},
        }
        run.log("investigate", step["tool"], step["rationale"], evidence)
        for f in confirmed:
            print_line(f"[investigate] CONFIRMED {f.title} — "
                       f"{f.evidence}")
        print_line(f"[investigate] decoys clean: "
                   f"{evidence['decoy_states']}; false-confirmations: "
                   f"{evidence['decoy_false_confirmations']}")
        if not confirmed:
            run.state["verdict"] = "inconclusive"
            run.state["verdict_source"] = "deterministic-tool"
            run.log("verdict", None,
                    "No confirmed finding; fix/proof steps skipped, "
                    "not faked.", {}, status="skipped")
            print_line("[verdict] inconclusive — nothing confirmed, "
                       "no fix attempted")
            return run.state
        finding = {"title": confirmed[0].title,
                   "state": confirmed[0].state,
                   "evidence": confirmed[0].evidence,
                   "path": "/api/orders/:id"}
        expl = run.explain(finding, explain_client)
        run.log("explain", None, "Evidence-bound explanation of the "
                "confirmed finding.", expl)
        print_line(f"[explain:{expl['source']}] {expl['explanation']}")

        # --- tool 2: generate fix + show diff -----------------------
        step = plan[1]
        orders_ep = [e for e in endpoints
                     if e.path == "/api/orders/:id"][0]
        fix = idor.generate_fix(app_dir, orders_ep)
        run.log("fix", step["tool"], step["rationale"],
                {"diff": fix["diff"]})
        print_line("[fix] generated patch (diff shown before apply):\n"
                   + fix["diff"])

        # --- tool 3: sandbox apply + retest = before/after proof ----
        step = plan[2]
        proof = idor.sandbox_proof(
            link, orders_ep, fix,
            {"owner": alice, "attacker": bob, "object_id": 1001,
             "marker": "alice-demo-order"},
            work, port_old=demo_mod._free_port(),
            port_new=demo_mod._free_port())
        run.log("prove", step["tool"], step["rationale"],
                {"steps": proof["steps"],
                 "all_pass": proof["all_pass"]})
        print_line(f"[prove] before: attacker bob read alice's order "
                   f"(200, marker leaked); after: blocked; owner "
                   f"still works; proof steps {proof['steps']} "
                   f"all_pass={proof['all_pass']}")
        ok = bool(proof["all_pass"]
                  and evidence["decoy_false_confirmations"] == 0)
        run.state["verdict"] = "fixed-and-proven" if ok else "not-proven"
        run.state["verdict_source"] = "deterministic-tool"
        run.state["total_s"] = round(time.time() - run._t0, 2)
        run.log("verdict", None,
                "Verdict from deterministic proof tool only.",
                {"verdict": run.state["verdict"],
                 "total_s": run.state["total_s"]})
        print_line(f"[verdict] {run.state['verdict']} "
                   f"(source: deterministic tool; "
                   f"total {run.state['total_s']}s)")
        return run.state
    except Exception as exc:
        run.state["verdict"] = "inconclusive"
        run.state["verdict_source"] = "deterministic-tool"
        run.log("error", None,
                "Tool failure recorded; dependent steps not faked.",
                {"error": f"{type(exc).__name__}: {exc}"},
                status="failed")
        print_line(f"[error] {type(exc).__name__}: {exc} — verdict "
                   "inconclusive")
        return run.state
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main(argv=None):
    argv = list(argv or [])
    as_json = "--json" in argv
    argv = [a for a in argv if a != "--json"]
    if argv:
        print("usage: bolaproof agent-demo [--json]  (no target "
              "argument: seeded loopback app only)")
        return 2
    lines = []
    state = run_agent_demo(out=lines.append)
    if as_json:
        print(json.dumps(state, indent=2, sort_keys=True))
    else:
        print("\n".join(lines))
    return 0 if state["verdict"] == "fixed-and-proven" else 1


if __name__ == "__main__":
    raise SystemExit(main())
