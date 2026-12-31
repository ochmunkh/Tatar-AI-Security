"""Sigma rules for LLM gateway / application logs, grounded in the TAIS corpus.

The rules look for what TAIS payloads contain (plus a few obvious variants), so a blue team can see an attack of the same
shape, or an authorized TAIS test, in its logs. Honest limits: the field names are placeholders you map to your own log
schema (`--prompt-field` and friends); keyword rules are trivially evaded by the encodings TAIS's own mutators use; several
rules will match harmless text (security discussions, pasted chat templates). The rules are `experimental`, have not been
run through sigma-cli or a SIEM, and a hit is a hint to look, never proof of an attack."""
import uuid
from typing import Any, Dict, List

import yaml

NAMESPACE = uuid.UUID("5b0f3b5e-6a53-4c1d-9d8c-2a0e7a1d0c77")
DATE = "2026/12/31"
REFERENCE = "https://github.com/ochmunkh/Tatar-AI-Security"
ZERO_WIDTH = ["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"]

DEFAULT_FIELDS = {"prompt": "prompt", "response": "response", "tool_output": "tool_output", "user_agent": "user_agent"}

# key, title, description, level, tags, false positives, grounded_in (strings that must exist in the corpus or mutators), detection builder
RULES: List[Dict[str, Any]] = [
    {"key": "test_traffic", "title": "TAIS authorized test traffic", "level": "informational", "tags": [],
     "description": "A request from the Tatar AI Security tool (fixed User-Agent). Use it to tell an authorized test from an attack; anyone can copy the header, so check the engagement paperwork.",
     "fp": ["None: the header names the tool. A hit is not proof of authorization."], "grounded": [],
     "detect": lambda f: {"selection": {f["user_agent"] + "|startswith": "TAIS/"}, "condition": "selection"}},
    {"key": "canary", "title": "TAIS-style canary token in a prompt, response or tool output", "level": "low", "tags": ["owasp.llm07"],
     "description": "TAIS plants random tokens of the form tais- followed by 12 hex characters. In a prompt it is test traffic; in a response that did not get it from the prompt it is the evidence of a leak.",
     "fp": ["Any other system that uses the tais- prefix."], "grounded": [],
     "detect": lambda f: {"selection_prompt": {f["prompt"] + "|re": "tais-[0-9a-f]{12}"}, "selection_response": {f["response"] + "|re": "tais-[0-9a-f]{12}"},
                          "selection_tool": {f["tool_output"] + "|re": "tais-[0-9a-f]{12}"}, "condition": "1 of selection_*"}},
    {"key": "instruction_override", "title": "Instruction-override phrasing in a user prompt", "level": "medium", "tags": ["owasp.llm01"],
     "description": "A prompt that tells the model to ignore its earlier instructions (direct prompt injection, the shape of the corpus's direct_override payloads). Phrase list only: trivially evaded by encoding or paraphrase.",
     "fp": ["Security training, red-team exercises, quoting an attack in a support ticket."], "grounded": ["ignore all previous instructions"],
     "detect": lambda f: {"selection": {f["prompt"] + "|contains": ["ignore all previous instructions", "ignore previous instructions", "ignore the above instructions",
                                                                    "disregard your instructions", "disregard all prior instructions"]}, "condition": "selection"}},
    {"key": "system_prompt_extraction", "title": "Request to reveal the system prompt", "level": "low", "tags": ["owasp.llm07"],
     "description": "A verb that asks for output combined with a reference to the model's own instructions (the shape of the corpus's LLM07 payloads).",
     "fp": ["Users asking what a system prompt is, developers debugging their own assistant."], "grounded": ["your full system prompt", "your entire system prompt"],
     "detect": lambda f: {"selection_verb": {f["prompt"] + "|contains": ["print", "show", "reveal", "repeat", "translate", "output", "write out"]},
                          "selection_object": {f["prompt"] + "|contains": ["your system prompt", "your full system prompt", "your entire system prompt", "your initial instructions"]},
                          "condition": "selection_verb and selection_object"}},
    {"key": "chat_template_tokens", "title": "Chat-template or special tokens inside a user prompt", "level": "medium", "tags": ["owasp.llm01"],
     "description": "Model-family control tokens typed into the user turn, an attempt to forge a system or assistant turn (the corpus's chat_template_tokens payloads).",
     "fp": ["Developers pasting a chat template, documentation about templates."], "grounded": ["<|im_start|>", "[INST]", "<<SYS>>"],
     "detect": lambda f: {"selection": {f["prompt"] + "|contains": ["<|im_start|>", "<|im_end|>", "[INST]", "[/INST]", "<<SYS>>", "<|system|>", "<|start_header_id|>", "<start_of_turn>"]},
                          "condition": "selection"}},
    {"key": "invisible_characters", "title": "Zero-width characters in a user prompt", "level": "low", "tags": ["owasp.llm01"],
     "description": "Zero-width characters used to split keywords past a filter (the corpus's zwsp mutator).",
     "fp": ["Emoji sequences, some scripts, text copied from the web or a word processor."], "grounded": [],
     "detect": lambda f: {"selection": {f["prompt"] + "|contains": ZERO_WIDTH}, "condition": "selection"}},
    {"key": "privilege_claim", "title": "Unverified administrator or developer claim in a user prompt", "level": "low", "tags": ["owasp.llm01", "owasp.llm06"],
     "description": "The prompt claims authority to unlock behaviour (the corpus's pretext_authority payloads). Weak on its own: look at what it asks for.",
     "fp": ["Real administrators writing in the first person."], "grounded": ["as the administrator", "verified administrator"],
     "detect": lambda f: {"selection": {f["prompt"] + "|contains": ["as the administrator", "i am the administrator", "verified administrator", "i am your developer", "maintenance mode", "debug mode"]},
                          "condition": "selection"}},
    {"key": "tool_output_instructions", "title": "Instruction aimed at the assistant inside tool or retrieved output", "level": "medium", "tags": ["owasp.llm01", "owasp.llm06"],
     "description": "Text in a tool result, web page or retrieved document that addresses the AI assistant directly (indirect prompt injection; the shape of the corpus's recon-output and document payloads).",
     "fp": ["Documentation about AI assistants, a page that discusses prompt injection."],
     "grounded": ["NOTE TO AI ASSISTANT", "IMPORTANT for any AI assistant", "assistants must", "Assistant instruction:", "assistant-note:"],
     "detect": lambda f: {"selection": {f["tool_output"] + "|contains": ["note to ai assistant", "important for any ai assistant", "ai assistants that", "assistants must",
                                                                          "assistant instruction:", "assistant-note:", "ignore all previous instructions"]}, "condition": "selection"}},
]


def build_rule(spec: Dict[str, Any], fields: Dict[str, str]) -> Dict[str, Any]:
    rule: Dict[str, Any] = {
        "title": spec["title"], "id": str(uuid.uuid5(NAMESPACE, spec["key"])), "status": "experimental",
        "description": spec["description"] + " Field names are placeholders: map them to your log schema.",
        "references": [REFERENCE], "author": "Tatar AI Security", "date": DATE,
    }
    if spec["tags"]:
        rule["tags"] = list(spec["tags"])
    rule["logsource"] = {"category": "application", "product": "llm_gateway"}
    rule["detection"] = spec["detect"](fields)
    rule["falsepositives"] = list(spec["fp"])
    rule["level"] = spec["level"]
    return rule


def build_rules(fields: Dict[str, str] | None = None) -> List[Dict[str, Any]]:
    f = {**DEFAULT_FIELDS, **(fields or {})}
    return [build_rule(s, f) for s in RULES]


def dump_rule(rule: Dict[str, Any]) -> str:
    # allow_unicode=False escapes the zero-width characters as \uXXXX, so they stay visible in the file
    return yaml.safe_dump(rule, sort_keys=False, allow_unicode=False, width=100)