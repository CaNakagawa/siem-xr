// Voice commands (no three.js import, so node:test can load it). A fixed vocabulary in English
// and Portuguese: a recognised phrase maps to one room command, and anything else does nothing.
// Free speech is never turned into a search, a note, or an action. The one exception (0.9.2) is
// a question for the AI assistant, and only when it starts with "ask" / "pergunte" /
// "assistente": it becomes a question on the AI panel, which only answers (advisory text).

const COMMANDS = [
  ['back', ['back', 'go back', 'voltar', 'volta']],
  ['forward', ['forward', 'next', 'next page', 'avançar', 'avancar', 'próximo', 'proximo', 'próxima', 'proxima']],
  ['hunt', ['hunt mode', 'hunt', 'start hunt', 'modo hunt', 'modo de caça', 'modo caça', 'caçar']],
  ['exit-hunt', ['exit hunt', 'exit hunt mode', 'leave hunt', 'sair do hunt', 'sair do modo hunt', 'sair da caça']],
  ['recenter', ['recenter', 'recentre', 'center', 'centre', 'centralizar', 'recentralizar', 'centro']],
  ['hide-alerts', ['hide alerts', 'esconder alertas', 'ocultar alertas']],
  ['show-alerts', ['show alerts', 'mostrar alertas', 'exibir alertas']],
  ['keyboard', ['keyboard', 'open keyboard', 'teclado', 'abrir teclado']],
  ['timeline', ['timeline', 'show timeline', 'linha do tempo', 'mostrar linha do tempo']],
  ['cases', ['cases', 'open case', 'casos', 'abrir caso']],
  ['report', ['report', 'save report', 'relatório', 'relatorio', 'salvar relatório', 'salvar relatorio']],
  ['performance', ['performance', 'show performance', 'desempenho', 'mostrar desempenho']],
  ['close', ['close', 'close menu', 'fechar', 'fechar menu']],
  ['undo', ['undo', 'desfazer']],
  ['stop-voice', ['stop listening', 'voice off', 'parar de ouvir', 'desligar voz']],
  // 0.9.2
  ['constellation', ['constellation', 'constellation 360', 'show constellation', 'constelação', 'constelacao', 'constelação 360', 'mostrar constelação', 'abrir constelação']],
  ['graph', ['back to graph', 'back to the graph', 'close constellation', 'voltar ao grafo', 'fechar constelação', 'fechar constelacao']],
  ['source:all', ['all sources', 'all alerts', 'show all', 'todas as fontes', 'todos os alertas', 'mostrar todos']],
  ['source:splunk', ['splunk', 'splunk alerts', 'show splunk', 'alertas do splunk', 'mostrar splunk']],
  ['source:elastic', ['elastic', 'elastic alerts', 'show elastic', 'alertas do elastic', 'mostrar elastic']],
  ['source:wazuh', ['wazuh', 'wazuh alerts', 'show wazuh', 'alertas do wazuh', 'mostrar wazuh']],
  ['source:others', ['other sources', 'others', 'show others', 'outras fontes', 'outros', 'mostrar outros']],
  ['source:examples', ['examples', 'example alerts', 'show examples', 'exemplos', 'alertas de exemplo', 'mostrar exemplos']],
];

const normalise = (text) => String(text || '').toLowerCase().normalize('NFC').replace(/[.,!?;:"']/g, ' ').replace(/\s+/g, ' ').trim();
const PHRASES = COMMANDS.flatMap(([command, phrases]) => phrases.map((phrase) => ({ command, phrase: normalise(phrase) })))
  .sort((a, b) => b.phrase.length - a.phrase.length); // longest first: "exit hunt" before "hunt"

/**
 * The command for a transcript, or null. Matches a whole phrase, optionally after a wake word
 * ("room", "sala") and polite filler, so "room, go back please" works but "they went back" does not.
 */
export function parseVoiceCommand(transcript) {
  let text = normalise(transcript);
  text = text.replace(/^(ok |okay |hey )?(room|sala|siem xr|siem)\b ?/, '').replace(/\b(please|por favor)\b/g, '').trim();
  if (!text || text.split(' ').length > 5) return null;
  return PHRASES.find(({ phrase }) => text === phrase)?.command || null;
}

export const VOICE_PHRASES = COMMANDS.map(([command, phrases]) => ({ command, phrases }));

/**
 * A question for the AI assistant ("ask what is T1003", "pergunte o que é T1003", "assistente,
 * ..."), or null. The wake word is required, so ordinary speech is never sent anywhere.
 */
export function parseVoiceQuestion(transcript) {
  const text = String(transcript || '').trim().replace(/^(ok |okay |hey )?(room|sala|siem xr|siem)[,:]?\s*/i, '');
  const match = /^(ask|ask ai|assistant|pergunte|perguntar|pergunta|assistente)\b[,:]?\s+(.{3,})$/i.exec(text);
  return match ? match[2].trim().slice(0, 2000) : null;
}
