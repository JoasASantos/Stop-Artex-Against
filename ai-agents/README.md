# Defensive prompts and agents

| What | For |
|---|---|
| [`../PROMPT.md`](../PROMPT.md) | Full audit in 10 layers. Paste it into any AI. |
| `soc_triage.py` | Classifies `artex_hunt.py` findings with structured output. |
| `subagents/*.md` | Four ready roles. In Claude Code, copy them to `.claude/agents/`. In another AI, use the text below the header as the system prompt. |

## Using AI in the SOC without opening another hole

1. **Logs are hostile input.** The attacker writes the User-Agent, the path and the file name, and can put instructions there. Separate data from instructions, and do not rely on that alone.
2. **What reads external content does not act.** `soc_triage.py` has no tools at all. Containment is a different program with fixed rules, an allowlist and a cap per run.
3. **Check evidence in code.** Citations that are not in the data are dropped.
4. **A human approves** account blocks, isolation and key rotation.
5. **Send the minimum.** `--show-request` prints what would be sent. Paths may hold personal data.
6. **Label guesses.** Eye Security saw one agent's guess ("probably guest Wi-Fi") spread into five documents in a day before anyone checked it.

ARTEX itself is the cautionary tale: up to 0.7.0, content from a target could become code execution in the agent (GHSA-9fqx-7xv3-gj58).
