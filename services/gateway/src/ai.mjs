// AI research assistant (0.9.2): advisory answers to the analyst's questions, from any provider
// the owner configures. Zero dependencies: each provider is called over HTTPS with the shared
// connector client (TLS always verified; plain HTTP only to loopback, e.g. a local Ollama).
//
// Providers (a provider is offered when its key is set; the analyst picks one on the headset):
//   claude    ANTHROPIC_API_KEY   Messages API, model SIEMXR_AI_CLAUDE_MODEL (default claude-opus-5-5)
//   openai    OPENAI_API_KEY      Chat Completions, model SIEMXR_AI_OPENAI_MODEL (required)
//   deepseek  DEEPSEEK_API_KEY    OpenAI-compatible, model SIEMXR_AI_DEEPSEEK_MODEL (default deepseek-chat)
//   custom    SIEMXR_AI_CUSTOM_URL + SIEMXR_AI_CUSTOM_MODEL (+ SIEMXR_AI_CUSTOM_KEY): any
//             OpenAI-compatible endpoint (OpenRouter, Groq, Mistral, a local Ollama or LM Studio)
//
// Boundaries:
// - Advisory only. The model gets no tools: it cannot run hunts, change statuses or touch the
//   desktop. The answer is text on a panel, and the analyst decides.
// - Alert data leaves the gateway only when the owner allows it: SIEMXR_AI_ALERT_CONTEXT=case
//   (0.9.7; default off, so only questions are sent). Then the analyst chooses per question:
//   'question' sends only the question; 'case' adds the alerts under investigation as the gateway itself holds them (users masked as on
//   screen, at most 8 alerts, no raw events). Keys never reach the headset or the logs.

import { checkBaseUrl, request } from '../../../packages/connectors/lib/http.mjs';

const MAX_QUESTION = 2000;
const MAX_ANSWER_TOKENS = 8000;
const TIMEOUT_MS = 120_000;

const SYSTEM = [
  'You are the research assistant inside SIEM XR, a mixed-reality security operations room.',
  'A SOC analyst asks you questions while triaging alerts and hunting. Your role is advisory: you cannot run searches, change alert statuses or act on systems, and you never claim to have done so.',
  'Answer in the language of the question. Be concise: the answer is read on a floating panel in a headset, so lead with the conclusion, then at most a few short points (about 180 words in total unless asked for more).',
  'When useful, suggest next investigative steps and a query the analyst could run (Splunk SPL, Elastic ES|QL or KQL), labelled with its language. Mention ATT&CK technique ids where they help.',
  'Say plainly when the context is not enough to conclude, and never invent indicators, hosts or events that are not in the context.',
].join(' ');

/** Providers the owner configured, from the gateway environment. */
export function aiProviders(env) {
  const out = [];
  if (env.ANTHROPIC_API_KEY) out.push({ id: 'claude', label: 'Claude', kind: 'anthropic', url: 'https://api.anthropic.com/v1/messages', key: env.ANTHROPIC_API_KEY, model: env.SIEMXR_AI_CLAUDE_MODEL || 'claude-opus-5-5' });
  if (env.OPENAI_API_KEY && env.SIEMXR_AI_OPENAI_MODEL) out.push({ id: 'openai', label: 'OpenAI', kind: 'openai', url: `${checkBaseUrl(env.SIEMXR_AI_OPENAI_URL || 'https://api.openai.com/v1', 'SIEMXR_AI_OPENAI_URL')}/chat/completions`, key: env.OPENAI_API_KEY, model: env.SIEMXR_AI_OPENAI_MODEL });
  if (env.DEEPSEEK_API_KEY) out.push({ id: 'deepseek', label: 'DeepSeek', kind: 'openai', url: 'https://api.deepseek.com/v1/chat/completions', key: env.DEEPSEEK_API_KEY, model: env.SIEMXR_AI_DEEPSEEK_MODEL || 'deepseek-chat' });
  if (env.SIEMXR_AI_CUSTOM_URL && env.SIEMXR_AI_CUSTOM_MODEL) out.push({ id: 'custom', label: String(env.SIEMXR_AI_CUSTOM_NAME || 'Custom').slice(0, 24), kind: 'openai', url: `${checkBaseUrl(env.SIEMXR_AI_CUSTOM_URL, 'SIEMXR_AI_CUSTOM_URL')}/chat/completions`, key: env.SIEMXR_AI_CUSTOM_KEY || '', model: env.SIEMXR_AI_CUSTOM_MODEL });
  return out;
}

/** What the headset may see about the providers (never keys or URLs with secrets). */
export function describeProviders(providers, preferred) {
  const fallback = providers.find((p) => p.id === preferred)?.id || providers[0]?.id || null;
  return { providers: providers.map(({ id, label, model }) => ({ id, label, model })), default: fallback };
}

/** Compact, masked context lines for the alerts under investigation. */
export function caseContext(alerts) {
  return alerts.slice(0, 8).map((alert, i) => [
    `Alert ${i + 1}: ${alert.title} [${alert.severity}, ${alert.status}, source ${alert.source}, ${alert.time}]`,
    alert.rule ? `  rule: ${String(alert.rule).slice(0, 160)}` : '',
    alert.techniques?.length ? `  ATT&CK: ${alert.techniques.slice(0, 10).join(', ')}` : '',
    alert.entities?.length ? `  indicators: ${alert.entities.slice(0, 20).map((e) => `${e.type}=${String(e.value).slice(0, 120)}`).join('; ')}` : '',
  ].filter(Boolean).join('\n')).join('\n');
}

/** The user message: the question, with the investigation context when the analyst chose it. */
export function buildPrompt(question, context) {
  return context
    ? `Alerts under investigation (users masked by SIEM XR):\n${context}\n\nAnalyst's question: ${question}`
    : `Analyst's question (no alert data shared): ${question}`;
}

/** Request body and headers for one provider. */
export function providerRequest(provider, prompt) {
  if (provider.kind === 'anthropic') {
    const body = {
      model: provider.model,
      max_tokens: MAX_ANSWER_TOKENS,
      system: SYSTEM,
      output_config: { effort: 'medium' },
      messages: [{ role: 'user', content: prompt }],
    };
    const headers = { 'content-type': 'application/json', 'x-api-key': provider.key, 'anthropic-version': '2026-10-21' };
    // Opus 5.5 / Fable / Sonnet 5.5: on a policy decline, let the API re-run on its recommended fallback.
    if (/^claude-(opus-5|fable-5|sonnet-5-5)/.test(provider.model)) { body.fallbacks = 'default'; headers['anthropic-beta'] = 'server-side-fallback-2026-07-01'; }
    return { headers, body };
  }
  return {
    headers: { 'content-type': 'application/json', ...(provider.key ? { authorization: `Bearer ${provider.key}` } : {}) },
    body: { model: provider.model, max_tokens: MAX_ANSWER_TOKENS, messages: [{ role: 'system', content: SYSTEM }, { role: 'user', content: prompt }] },
  };
}

/** The answer text from a provider response, or an error with a readable message. */
export function providerAnswer(provider, data) {
  if (provider.kind === 'anthropic') {
    if (data.stop_reason === 'refusal') return { refused: true, text: 'The model declined to answer this question.' };
    const text = (data.content || []).filter((block) => block.type === 'text').map((block) => block.text).join('\n').trim();
    return { text: text || '(no answer)', truncated: data.stop_reason === 'max_tokens', model: data.model };
  }
  const choice = data.choices?.[0];
  return { text: String(choice?.message?.content || '').trim() || '(no answer)', truncated: choice?.finish_reason === 'length', model: data.model };
}

export function createAssistant(env, { send = request } = {}) {
  const providers = aiProviders(env);
  return {
    get enabled() { return providers.length > 0; },
    /** True when the owner lets alert context reach the provider (SIEMXR_AI_ALERT_CONTEXT=case). */
    alertContext: String(env.SIEMXR_AI_ALERT_CONTEXT || '').toLowerCase() === 'case',
    describe: () => describeProviders(providers, env.SIEMXR_AI_DEFAULT),
    /** Ask one question; `alerts` are the gateway's own (masked) alerts when context is 'case'. */
    async ask({ providerId, question, alerts = [] }) {
      const provider = providers.find((p) => p.id === providerId) || providers.find((p) => p.id === env.SIEMXR_AI_DEFAULT) || providers[0];
      if (!provider) throw Object.assign(new Error('No AI provider is configured on the gateway.'), { statusCode: 503 });
      const text = String(question || '').trim();
      if (!text || text.length > MAX_QUESTION) throw Object.assign(new Error(`Ask a question of 1 to ${MAX_QUESTION} characters.`), { statusCode: 400 });
      const context = alerts.length && String(env.SIEMXR_AI_ALERT_CONTEXT || '').toLowerCase() === 'case' ? caseContext(alerts) : '';
      const { headers, body } = providerRequest(provider, buildPrompt(text, context));
      let response;
      try {
        response = await send(provider.url, { method: 'POST', headers, body: JSON.stringify(body), timeoutMs: TIMEOUT_MS, maxBytes: 2 * 1024 * 1024 });
      } catch (error) {
        // UpstreamError messages carry host, path and status only, never the key.
        throw Object.assign(new Error(`${provider.label}: ${error.status === 401 || error.status === 403 ? 'the API key was rejected' : error.status === 429 ? 'rate limited, try again shortly' : error.message}`), { statusCode: 502 });
      }
      const answer = providerAnswer(provider, JSON.parse(response.body));
      return { provider: provider.id, label: provider.label, model: answer.model || provider.model, shared: context ? 'case' : 'question', ...answer };
    },
  };
}
