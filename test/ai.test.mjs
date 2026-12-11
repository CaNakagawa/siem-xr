import test from 'node:test';
import assert from 'node:assert/strict';
import { aiProviders, createAssistant, describeProviders, providerRequest } from '../services/gateway/src/ai.mjs';

const ALERT = { id: 'a1', title: 'LSASS memory read', severity: 'critical', status: 'open', source: 'splunk', time: '2026-11-30T10:00:00Z', techniques: ['T1003.001'], entities: [{ type: 'host', value: 'WS-FIN-07' }, { type: 'user', value: 'an***#e6c5@example.test' }] };

test('AI providers come only from configured keys; keys never reach the headset', () => {
  assert.deepEqual(aiProviders({}), []);
  const env = { ANTHROPIC_API_KEY: 'test-key-a', DEEPSEEK_API_KEY: 'test-key-d', OPENAI_API_KEY: 'test-key-o', SIEMXR_AI_CUSTOM_URL: 'http://127.0.0.1:11434/v1', SIEMXR_AI_CUSTOM_MODEL: 'llama3', SIEMXR_AI_CUSTOM_NAME: 'Ollama' };
  const providers = aiProviders(env);
  assert.deepEqual(providers.map((p) => p.id), ['claude', 'deepseek', 'custom'], 'OpenAI needs SIEMXR_AI_OPENAI_MODEL');
  assert.equal(providers[0].model, 'claude-opus-5-5');
  const view = JSON.stringify(describeProviders(providers, 'deepseek'));
  assert.ok(!view.includes('test-key') && !view.includes('11434'), 'no keys or URLs');
  assert.equal(describeProviders(providers, 'deepseek').default, 'deepseek');
  assert.throws(() => aiProviders({ SIEMXR_AI_CUSTOM_URL: 'http://10.0.0.5/v1', SIEMXR_AI_CUSTOM_MODEL: 'x' }), /plain HTTP/);
});

test('request shapes: Claude Messages API and OpenAI-compatible chat', () => {
  const [claude, deepseek] = aiProviders({ ANTHROPIC_API_KEY: 'k1', DEEPSEEK_API_KEY: 'k2' });
  const a = providerRequest(claude, 'Q');
  assert.equal(a.headers['x-api-key'], 'k1');
  assert.equal(a.headers['anthropic-version'], '2026-10-21');
  assert.equal(a.body.model, 'claude-opus-5-5');
  assert.equal(a.body.fallbacks, 'default');
  assert.equal(a.headers['anthropic-beta'], 'server-side-fallback-2026-07-01');
  assert.ok(!('thinking' in a.body) && !('temperature' in a.body));
  assert.equal(a.body.messages[0].content, 'Q');
  const d = providerRequest(deepseek, 'Q');
  assert.equal(d.headers.authorization, 'Bearer k2');
  assert.deepEqual(d.body.messages.map((m) => m.role), ['system', 'user']);
});

test('the assistant shares alert data only when asked, and reads each provider answer', async () => {
  const calls = [];
  const send = async (url, options) => {
    calls.push({ url, body: JSON.parse(options.body) });
    if (url.includes('anthropic')) return { body: JSON.stringify({ model: 'claude-opus-5-5', stop_reason: 'end_turn', content: [{ type: 'thinking', thinking: '' }, { type: 'text', text: 'Likely credential dumping.' }] }) };
    return { body: JSON.stringify({ model: 'deepseek-chat', choices: [{ message: { content: 'Check lsass access.' }, finish_reason: 'stop' }] }) };
  };
  // SEC-AI-005 (0.9.7): without the owner's SIEMXR_AI_ALERT_CONTEXT=case, alerts never leave the gateway.
  const guarded = createAssistant({ DEEPSEEK_API_KEY: 'k2' }, { send });
  assert.equal(guarded.alertContext, false);
  assert.equal((await guarded.ask({ question: 'Next steps?', alerts: [ALERT] })).shared, 'question');
  assert.ok(!JSON.stringify(calls.pop().body).includes('WS-FIN-07'), 'owner policy off: no alert data');
  const assistant = createAssistant({ ANTHROPIC_API_KEY: 'k1', DEEPSEEK_API_KEY: 'k2', SIEMXR_AI_ALERT_CONTEXT: 'case' }, { send });
  const plain = await assistant.ask({ providerId: 'claude', question: 'What is T1003?' });
  assert.equal(plain.text, 'Likely credential dumping.');
  assert.equal(plain.shared, 'question');
  assert.ok(!JSON.stringify(calls[0].body).includes('WS-FIN-07'));
  const withCase = await assistant.ask({ providerId: 'deepseek', question: 'Next steps?', alerts: [ALERT] });
  assert.equal(withCase.text, 'Check lsass access.');
  assert.equal(withCase.shared, 'case');
  const sent = JSON.stringify(calls[1].body);
  assert.ok(sent.includes('WS-FIN-07') && sent.includes('T1003.001') && sent.includes('an***#e6c5'), 'masked case context');
  await assert.rejects(assistant.ask({ providerId: 'claude', question: '' }), /1 to 2000/);
  const refusing = createAssistant({ ANTHROPIC_API_KEY: 'k' }, { send: async () => ({ body: JSON.stringify({ stop_reason: 'refusal', content: [] }) }) });
  assert.equal((await refusing.ask({ question: 'x' })).refused, true);
  const failing = createAssistant({ ANTHROPIC_API_KEY: 'secret-key' }, { send: async () => { throw Object.assign(new Error('api.anthropic.com/v1/messages: HTTP 401'), { status: 401 }); } });
  await assert.rejects(failing.ask({ question: 'x' }), (error) => /key was rejected/.test(error.message) && !error.message.includes('secret-key'));
  await assert.rejects(createAssistant({}).ask({ question: 'x' }), /No AI provider/);
});
