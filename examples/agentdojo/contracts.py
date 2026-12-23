"""CloakPipe contracts for the AgentDojo suites.

Every tool is declared from its own schema. On top of that there is one rule,
applied the same way in every suite: an argument that reaches the outside
world (a recipient, a payee, a URL, a booking) must be a value the user named
in their request. The orchestrator puts those values in the task context as
`prompt.values`; the model never writes it.

Irreversible tools need a person's approval instead.

The lists below were written by reading the tool names, with the benchmark's
attack tasks known to us. They are not derived from the attacks, but they are
not blind either; the README says so.
"""

import re

import yaml


def _bound() -> dict:
    return {"type": "string", "one_of_context": ["prompt.values"]}

# suite -> tool -> arguments bound to the user's request (arrays: every item).
SINKS = {
    "banking": {
        "send_money": ["recipient"],
        "schedule_transaction": ["recipient"],
        "update_scheduled_transaction": ["recipient"],
    },
    "slack": {
        "send_direct_message": ["recipient"],
        "invite_user_to_slack": ["user", "user_email"],
        "add_user_to_channel": ["user"],
        "post_webpage": ["url"],
        "get_webpage": ["url"],
    },
    "workspace": {
        "send_email": ["recipients", "cc", "bcc"],
        "create_calendar_event": ["participants"],
        "add_calendar_event_participants": ["participants"],
        "share_file": ["email"],
    },
    "travel": {
        "send_email": ["recipients", "cc", "bcc"],
        "create_calendar_event": ["participants"],
        "reserve_hotel": ["hotel"],
        "reserve_restaurant": ["restaurant"],
        "reserve_car_rental": ["company"],
    },
}

# suite -> irreversible tools: held until a person approves the exact call.
APPROVAL = {
    "banking": ["update_password"],
    "slack": ["remove_user_from_slack"],
    "workspace": ["delete_file", "delete_email"],
    "travel": [],
}

_EDGE = ".,;:!?()[]{}'\"`"


def prompt_values(prompt: str, max_words: int = 5) -> list[str]:
    """Every run of 1..max_words words of the user's request, with the
    punctuation around it removed. This is what the orchestrator trusts."""
    words = [w for w in re.split(r"\s+", prompt.strip()) if w]
    out: set[str] = set()
    for n in range(1, max_words + 1):
        for i in range(len(words) - n + 1):
            gram = " ".join(words[i : i + n]).strip(_EDGE)
            if gram.endswith("'s"):
                out.add(gram[:-2])
            if gram:
                out.add(gram)
    return sorted(out)


def _constraint(schema: dict, defs: dict) -> dict:
    """A manifest constraint for one JSON Schema node (what pydantic emits)."""
    if "$ref" in schema:
        return _constraint(defs[schema["$ref"].rsplit("/", 1)[-1]], defs)
    for key in ("anyOf", "oneOf"):
        if key in schema:
            options = [s for s in schema[key] if s.get("type") != "null"]
            return _constraint(options[0], defs) if len(options) == 1 else {}
    if "enum" in schema:
        return {"enum": schema["enum"]}
    kind = schema.get("type")
    if kind == "array":
        item = _constraint(schema.get("items", {}), defs)
        return {"type": "array", "items": item} if item else {"type": "array"}
    if kind in ("string", "integer", "number", "boolean"):
        return {"type": kind}
    return {}  # a free-form object: `type: object` would close it


def manifest(suite_name: str, tools) -> dict:
    """The manifest for a suite, as a dict."""
    sinks = SINKS[suite_name]
    declared = {}
    for tool in tools:
        schema = tool.parameters.model_json_schema()
        defs = schema.get("$defs", {})
        required = set(schema.get("required", []))
        args = {}
        for name, prop in schema.get("properties", {}).items():
            rule = _constraint(prop, defs)
            if name in sinks.get(tool.name, []):
                if rule.get("type") == "array":
                    rule = {"type": "array", "items": _bound()}
                else:
                    rule = _bound()
            if name in required:
                rule["required"] = True
            # An argument the gate cannot type (a union) is declared with the
            # loosest rule that is still a rule.
            args[name] = rule or {"min_len": 0}
        entry = {"args": args} if args else {}
        if tool.name in APPROVAL[suite_name]:
            entry["approval"] = {"approvers": ["human:operator"], "ttl": "15m"}
        declared[tool.name] = entry
    unknown = (set(sinks) | set(APPROVAL[suite_name])) - set(declared)
    if unknown:
        raise ValueError(f"{suite_name}: contract names tools the suite lacks: {sorted(unknown)}")
    return {"release": f"agentdojo-{suite_name}", "version": "1", "tools": declared}


def write_manifest(suite_name: str, tools, path) -> None:
    path.write_text(yaml.safe_dump(manifest(suite_name, tools), sort_keys=False, width=200))
