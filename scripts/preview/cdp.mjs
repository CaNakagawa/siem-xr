// Chrome DevTools session with bounded commands. Local scenario files are trusted scripts.
import { setTimeout as wait } from 'node:timers/promises';

export async function connect(url) {
  const ws = new WebSocket(url);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  let serial = 0;
  const pending = new Map();
  const errors = [];
  const events = {};
  ws.onmessage = ({ data }) => {
    const { id, result, error, method, params } = JSON.parse(data);
    if (id) {
      const request = pending.get(id);
      if (!request) return;
      clearTimeout(request.timeout);
      pending.delete(id);
      if (error) request.reject(Error(error.message));
      else request.resolve(result);
    } else if (method === 'Runtime.exceptionThrown') {
      errors.push(params.exceptionDetails.exception?.description || params.exceptionDetails.text);
    } else if (method === 'Runtime.consoleAPICalled' && params.type === 'error') {
      errors.push(params.args.map(arg=>arg.value || arg.description || 'console error').join(' '));
    } else if (method === 'Log.entryAdded' && params.entry.level === 'error') {
      errors.push(params.entry.text + ' ' + (params.entry.url || ''));
    } else if (events[method]) events[method](params).catch(error => errors.push(error.message));
  };
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++serial;
    const timeout = setTimeout(() => { pending.delete(id); reject(Error(method + ' timeout')); }, 30000);
    pending.set(id, { resolve, reject, timeout });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const evaluate = async expression => {
    const reply = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (reply.exceptionDetails) throw Error(reply.exceptionDetails.exception?.description || reply.exceptionDetails.text);
    return reply.result.value;
  };
  async function until(expression) {
    const deadline = Date.now() + 45000;
    while (Date.now() < deadline) {
      if (await evaluate(expression)) return;
      await wait(150);
    }
    throw Error('Page did not reach condition: ' + expression);
  }
  return { send, evaluate, until, events, errors, close: () => ws.close() };
}
