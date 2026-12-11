# AI assistant

Ask questions while you triage and hunt, for example "what is this technique" or "write the SPL for logons to this host". Answers appear on the **AI assistant** panel.

Answers are advice only. The model has no tools. It cannot run hunts, change statuses or touch the desktop.

## Set up a provider

The assistant is off in the default `v1` profile.

1. Set `SIEMXR_PROFILE=lab` in `.env`.
2. Add a key for each provider you want, preferably with `npm run secrets -- set <NAME>` ([SECRETS.md](SECRETS.md)).
3. Restart the gateway.

| Provider | Key | Model setting |
|---|---|---|
| Anthropic | `ANTHROPIC_API_KEY` | `SIEMXR_AI_CLAUDE_MODEL` (default `claude-opus-5-5`) |
| OpenAI | `OPENAI_API_KEY` | `SIEMXR_AI_OPENAI_MODEL` (required) |
| DeepSeek | `DEEPSEEK_API_KEY` | `SIEMXR_AI_DEEPSEEK_MODEL` (default `deepseek-chat`) |
| Any OpenAI-compatible API | `SIEMXR_AI_CUSTOM_URL`, `SIEMXR_AI_CUSTOM_MODEL`, optional `SIEMXR_AI_CUSTOM_KEY` and `SIEMXR_AI_CUSTOM_NAME` | OpenRouter, Groq, Mistral, or a local model such as Ollama (`http://127.0.0.1:11434/v1`) |

Plain HTTP is allowed only to loopback. `SIEMXR_AI_DEFAULT` sets the provider a new headset starts with. Keys stay on the gateway.

## Use it in the headset

- Open it from the palm menu: **More > AI assistant**.
- Ask by voice (one question, then the microphone stops) or type on the floating keyboard.
- With voice control on, start a sentence with "ask". Speech without that word is never sent.
- In **Mixed reality**, the **AI** row switches provider and **AI sees** chooses what is shared:
  - **question only** (default): only your question is sent.
  - **alert + case**: your question plus up to 8 alerts under investigation (title, severity, status, source, time, rule, ATT&CK ids, indicators), with user names masked. Never raw events.

Alert data is sent only if the gateway also has `SIEMXR_AI_ALERT_CONTEXT=case`. Otherwise only questions leave, whatever the headset chooses.

The panel always shows which provider and model answered and what was shared.

## Privacy and limits

- Questions, and alert data if shared, go to the provider and follow its retention terms. A local model keeps everything on your computer.
- 10 questions a minute per session, up to 2000 characters each.
- The audit log records provider, model, what was shared and the question length. It never records the question text or keys.
