// Voice control (menu → Voice), through the browser's Web Speech API where it exists.
//
// Privacy: in Chrome-based browsers the speech is recognised by the browser vendor's online
// service, so the audio leaves the headset (to the vendor, not to SIEM XR). It is therefore
// off by default, turned on per session by the analyst, and stops when the page is hidden.
// Only the fixed phrases in voice-commands.js do anything; the transcript is not stored or sent,
// except a question that starts with "ask" / "pergunte" (0.9.2), which goes to the AI panel, and
// a one-shot dictation the analyst starts with the panel's "Ask by voice" button.

import { parseVoiceCommand, parseVoiceQuestion } from './voice-commands.js';

const Recognition = globalThis.SpeechRecognition || globalThis.webkitSpeechRecognition;

export function createVoice({ onCommand, onQuestion, onState, lang = navigator.language || 'en-US' }) {
  let recognizer = null;
  let wanted = false;

  function start() {
    if (!Recognition) return false;
    wanted = true;
    recognizer = new Recognition();
    recognizer.lang = /^pt/i.test(lang) ? 'pt-BR' : 'en-US';
    recognizer.continuous = true;
    recognizer.interimResults = false;
    recognizer.maxAlternatives = 3;
    recognizer.onresult = (event) => {
      for (let i = event.resultIndex; i < event.results.length; i++) {
        if (!event.results[i].isFinal) continue;
        const alternatives = [...event.results[i]];
        const question = parseVoiceQuestion(alternatives[0]?.transcript);
        if (question && onQuestion) { onQuestion(question); continue; }
        const command = alternatives.map((alternative) => parseVoiceCommand(alternative.transcript)).find(Boolean);
        if (command) onCommand(command);
      }
    };
    recognizer.onerror = (event) => { if (event.error === 'not-allowed' || event.error === 'service-not-allowed') { wanted = false; onState?.(false, 'Microphone or speech service not allowed'); } };
    // Recognition stops by itself after silence; keep listening while the analyst wants it.
    recognizer.onend = () => { if (wanted && !document.hidden) { try { recognizer.start(); } catch { /* already started */ } } else onState?.(false); };
    try { recognizer.start(); } catch { return false; }
    onState?.(true);
    return true;
  }

  function stop() {
    wanted = false;
    try { recognizer?.stop(); } catch { /* not running */ }
    recognizer = null;
    onState?.(false);
  }

  document.addEventListener('visibilitychange', () => { if (document.hidden && wanted) stop(); });

  /** One-shot dictation (the AI panel's Ask by voice): resolves with the text, or '' on silence. */
  function dictate() {
    if (!Recognition) return Promise.resolve('');
    const wasOn = wanted;
    if (wasOn) stop();
    return new Promise((resolve) => {
      const once = new Recognition();
      once.lang = /^pt/i.test(lang) ? 'pt-BR' : 'en-US';
      once.continuous = false;
      once.interimResults = false;
      let text = '';
      once.onresult = (event) => { text = event.results[0]?.[0]?.transcript || ''; };
      once.onend = () => { resolve(text.trim()); if (wasOn) start(); };
      once.onerror = () => {};
      try { once.start(); } catch { resolve(''); }
    });
  }

  return {
    dictate,
    available: Boolean(Recognition),
    get on() { return wanted; },
    toggle: () => (wanted ? (stop(), false) : start()),
    stop,
  };
}
