// Page language (Settings ▸ Language). English is the source text everywhere; Português (Brasil)
// translates the web page: toolbar, detail panel, dialogs, help, the messages the page shows, and
// the detail panel's drawn text. The 3D room's own text stays in English for now.
//
// How: the page keeps writing English. Each text node and each title / aria-label / placeholder /
// data-caption is looked up here (exact sentences first, then patterns for sentences that carry
// data, such as an alert title), and a MutationObserver translates what the page writes later.
// No three.js import, so node:test can load it.

export const LANGS = ['en', 'pt-BR'];
const LANG_KEY = 'siemxr.lang';

let current = null;
/** The chosen language: 'en' (default) or 'pt-BR'. */
export function lang() {
  if (current) return current;
  try { current = globalThis.localStorage?.getItem(LANG_KEY) === 'pt-BR' ? 'pt-BR' : 'en'; } catch { current = 'en'; }
  return current;
}
export function setLang(value) { current = value === 'pt-BR' ? 'pt-BR' : 'en'; }

const STATUS_PT = { open: 'aberto', acknowledged: 'assumido', escalated: 'escalado', closed: 'fechado' };

/** Whole sentences and labels, as the page writes them (spaces collapsed). */
const PT = {
  // Start, pairing and sign-in
  'Opening SIEM XR…': 'Abrindo o SIEM XR…',
  'Pair your device': 'Parear o dispositivo',
  'Enter the 8-digit code your trainer gives you.': 'Digite o código de 8 dígitos que o instrutor fornecer.',
  'Pairing code': 'Código de pareamento',
  'Pair device': 'Parear dispositivo',
  '8-digit code': 'código de 8 dígitos',
  'For the trainer / host': 'Para o instrutor / anfitrião',
  'On the gateway computer, show the pairing QR with': 'No computador do gateway, mostre o QR de pareamento com',
  'or create a named pairing with:': 'ou crie um pareamento com nome:',
  'Sign in with your organisation': 'Entrar com a sua organização',
  'Sign in': 'Entrar',
  'Connecting…': 'Conectando…',
  'Connecting': 'Conectando',
  // Toolbar
  'Remote desktop': 'Área de trabalho remota',
  'Hunt mode': 'Modo Hunt',
  'Exit Hunt mode': 'Sair do modo Hunt',
  'Hunt mode (H opens and closes it). With an alert selected, investigates it. Escape also leaves.': 'Modo Hunt (H abre e fecha). Com um alerta selecionado, investiga esse alerta. Escape também sai.',
  'Exit Hunt mode (H or Escape)': 'Sair do modo Hunt (H ou Escape)',
  'TRAINING': 'TREINAMENTO',
  'Simulated example alerts are on. Turn them off in Settings.': 'Os alertas de exemplo simulados estão ligados. Desligue em Configurações.',
  'Triage log': 'Registro de triagem',
  'Every status change, to add verdicts, reasons and notes': 'Cada mudança de estado, para incluir vereditos, motivos e notas',
  'Settings': 'Configurações',
  'Checking headset…': 'Verificando o headset…',
  'Room controls': 'Controles da sala',
  'Exit': 'Sair',
  '3D unavailable': '3D indisponível',
  'Sign out': 'Sair da conta',
  'Sign-out failed. Please retry.': 'Falha ao sair. Tente de novo.',
  'Loading room…': 'Carregando a sala…',
  'Loading snapshot…': 'Carregando o resumo…',
  'Read-only snapshot': 'Resumo somente leitura',
  'Snapshot unavailable': 'Resumo indisponível',
  'Could not retrieve alerts. Refresh to try again.': 'Não foi possível obter os alertas. Atualize para tentar de novo.',
  // Remote desktop
  'Linux desktop': 'Área de trabalho Linux',
  'Back to alerts': 'Voltar aos alertas',
  'Check that this session has desktop access. If it needs to be granted, create a pairing with': 'Verifique se esta sessão tem acesso à área de trabalho. Se for preciso conceder, crie um pareamento com',
  '. On the Linux gateway host, build the local RDP client with': '. No host Linux do gateway, compile o cliente RDP local com',
  'and check the xrdp certificate. If GNOME exits after sign-in, see': 'e verifique o certificado do xrdp. Se o GNOME fechar depois do login, veja',
  'Connect': 'Conectar',
  'Remote Linux desktop. Click to focus and type. Escape closes the panel.': 'Área de trabalho Linux remota. Clique para focar e digitar. Escape fecha o painel.',
  // Settings
  'Saved in this browser only. Sign-out clears them.': 'Salvas só neste navegador. Sair da conta apaga as configurações.',
  'Mode and simulated data': 'Modo e dados simulados',
  'Normal: live alerts only, no simulated data': 'Normal: só alertas reais, sem dados simulados',
  'Training / tutorial: adds simulated example alerts (EXAMPLES tab) and replays the guide': 'Treinamento / tutorial: adiciona alertas de exemplo simulados (aba EXAMPLES) e repete o guia',
  'This gateway keeps no example alerts (SIEMXR_EXAMPLE_ALERTS=0), so training mode only replays the guide.': 'Este gateway não tem alertas de exemplo (SIEMXR_EXAMPLE_ALERTS=0); o modo treinamento só repete o guia.',
  'Appearance': 'Aparência',
  'Severity colours': 'Cores de severidade',
  'Default': 'Padrão',
  'Colour-blind safe': 'Seguro para daltonismo',
  'High contrast': 'Alto contraste',
  'Text size (this page and the room)': 'Tamanho do texto (esta página e a sala)',
  'Language: the room\'s own text stays in English for now.': 'Idioma: o texto da sala 3D continua em inglês por enquanto.',
  'Alert wall': 'Parede de alertas',
  'Start on tab': 'Abrir na aba',
  'Show alerts from': 'Mostrar alertas de',
  'All severities': 'Todas as severidades',
  'High and critical': 'Alta e crítica',
  'Critical only': 'Só crítica',
  'Room': 'Sala',
  'Reset the room layout': 'Restaurar o layout da sala',
  'Replay the first-run guide': 'Repetir o guia inicial',
  'Room layout reset.': 'Layout da sala restaurado.',
  'The guide starts again in the room.': 'O guia recomeça na sala.',
  'Cancel': 'Cancelar',
  'Save': 'Salvar',
  // Verdict dialog and triage log
  'Close this alert': 'Fechar este alerta',
  'Close alert': 'Fechar alerta',
  'Show': 'Mostrar',
  'Everything': 'Tudo',
  'To complete (no verdict or reason)': 'A completar (sem veredito ou motivo)',
  'Decided in the headset': 'Decididos no headset',
  'Refresh': 'Atualizar',
  'Done': 'Concluir',
  'When (UTC)': 'Quando (UTC)',
  'Alert': 'Alerta',
  'Change': 'Mudança',
  'Verdict': 'Veredito',
  'Reason': 'Motivo',
  'Note': 'Nota',
  'By': 'Por',
  'Loading…': 'Carregando…',
  'Nothing here. Status changes made in the headset or on this page appear in this list.': 'Nada aqui. As mudanças de estado feitas no headset ou nesta página aparecem nesta lista.',
  // Detail panel
  'Alert detail': 'Detalhe do alerta',
  'Alert details': 'Detalhes do alerta',
  'Selected alert': 'Alerta selecionado',
  'Dismiss alert details': 'Fechar os detalhes do alerta',
  'Triage status actions': 'Ações de estado da triagem',
  'Change alert status': 'Mudar o estado do alerta',
  'Take it': 'Assumir',
  'Escalate…': 'Escalar…',
  'Close…': 'Fechar…',
  'Undo': 'Desfazer',
  'Investigate ▶': 'Investigar ▶',
  'Return to the queue': 'Voltar à fila',
  'Acknowledge: you are on it, and your name shows on the card': 'Assumir: você está cuidando dele, e seu nome aparece no card',
  'Escalate: pick a ready-made reason (or leave it for later)': 'Escalar: escolha um motivo pronto (ou deixe para depois)',
  'Close: pick a verdict and a reason (or leave them for later)': 'Fechar: escolha um veredito e um motivo (ou deixe para depois)',
  'Undo the last status change (Ctrl+Z)': 'Desfazer a última mudança de estado (Ctrl+Z)',
  'Open a case for this alert: its history, the graph and the first searches': 'Abrir um caso para este alerta: histórico, grafo e primeiras buscas',
  // Desktop help
  'Desktop controls': 'Controles do desktop',
  'Select a card to inspect it. Drag empty space to look around or scroll to move. Drag a card to carry it. Throw right or up to escalate, left to acknowledge, or down to close.': 'Selecione um card para ver os detalhes. Arraste um espaço vazio para olhar em volta, ou role para se mover. Arraste um card para carregá-lo. Jogue para a direita ou para cima para escalar, para a esquerda para assumir, ou para baixo para fechar.',
  'Hunt mode on and off (with an alert selected: investigate it; to type a name that starts with H, tap the box first) ·': 'Liga e desliga o modo Hunt (com um alerta selecionado: investiga; para digitar um nome que começa com H, toque antes na caixa) ·',
  'Leave Hunt mode or clear the selection ·': 'Sai do modo Hunt ou limpa a seleção ·',
  'Undo ·': 'Desfazer ·',
  'Room controls (filters, undo) ·': 'Controles da sala (filtros, desfazer) ·',
  'Mixed reality ·': 'Realidade mista ·',
  'Recenter. Tap CRITICAL or HIGH in the header to show only those. Scroll over a window to enlarge it (over the graph hold Shift to turn it); Settings ▸ Text size enlarges the room\'s text too. Settings ▸ Language: English or Português (the room\'s own text stays in English).': 'Recentralizar. Toque em CRITICAL ou HIGH no cabeçalho para mostrar só esses. Role sobre uma janela para ampliá-la (sobre o grafo, segure Shift para girá-lo); Configurações ▸ Tamanho do texto também amplia o texto da sala. Configurações ▸ Idioma: inglês ou português (o texto da sala 3D continua em inglês).',
  // Read-only snapshot and lost connection
  'Alert snapshot': 'Resumo dos alertas',
  '3D view unavailable. This read-only list updates when you refresh it.': 'Vista 3D indisponível. Esta lista somente leitura muda quando você atualiza.',
  'Refresh alerts': 'Atualizar alertas',
  'Lost connection to the training server.': 'Conexão perdida com o servidor de treinamento.',
  'Your current view may be out of date. Reconnect to continue.': 'O que você vê pode estar desatualizado. Reconecte para continuar.',
  'Try again': 'Tentar de novo',
  'If this keeps happening, ask your trainer.': 'Se continuar acontecendo, fale com o instrutor.',
  'On the gateway computer, reconnect the headset with USB or adb over Wi-Fi, then run': 'No computador do gateway, reconecte o headset por USB ou adb via Wi-Fi e rode',
  'from the SIEM XR folder.': 'na pasta do SIEM XR.',
  // Messages (toasts, detail-panel feedback)
  'Note added to the case': 'Nota adicionada ao caso',
  'Type the note, then press Enter or Save note (start with "Conclusion:" for the report summary)': 'Digite a nota e tecle Enter ou Save note (comece com "Conclusion:" para o resumo do relatório)',
  'The console (searches, + Note, Report) is to your left': 'O console (buscas, + Note, Report) está à sua esquerda',
  'The alert history (every related alert) is on the investigation panel': 'O histórico de alertas (todos os relacionados) está no painel da investigação',
  'Layout reset to your saved default': 'Layout restaurado para o seu padrão salvo',
  'Started from your saved default layout': 'Começou pelo seu layout padrão salvo',
  'Wall placed on the surface': 'Parede colocada na superfície',
  'Showing every severity': 'Mostrando todas as severidades',
  // Detail panel, drawn part
  'TIME': 'HORA', 'REPEATS': 'REPETIÇÕES', 'STATUS': 'ESTADO', 'MEANS': 'SIGNIFICA', 'RULE': 'REGRA', 'SOURCE': 'ORIGEM',
  'ENTITIES': 'ENTIDADES', 'ALSO OPEN ON': 'TAMBÉM ABERTO EM', 'LAST ACTION': 'ÚLTIMA AÇÃO',
  'open · nobody has taken it': 'aberto · ninguém assumiu',
  // Plain meanings (alert-facts.js PLAIN)
  'Someone may be reading passwords from memory. Check who ran it and where that account signs in next.': 'Alguém pode estar lendo senhas da memória. Veja quem executou e onde essa conta entra em seguida.',
  'A login to another machine over the network. Check that this user normally connects to that host.': 'Um login em outra máquina pela rede. Confirme se esse usuário costuma se conectar a esse host.',
  'A hidden or encoded command. Decode it and check what it runs.': 'Um comando escondido ou codificado. Decodifique e veja o que ele executa.',
  'A program dressed up as a normal one. Check its path and what started it.': 'Um programa disfarçado de programa comum. Veja o caminho dele e o que o iniciou.',
  'A scan for open services on the network. Check whether this host is an approved scanner.': 'Uma varredura de serviços abertos na rede. Veja se este host é um scanner autorizado.',
  'Remote management (WMI) ran a command. Check that an administrator expected it.': 'A gerência remota (WMI) executou um comando. Confirme se um administrador esperava isso.',
  'A scheduled task, which can run a program again later. Check what it runs and who created it.': 'Uma tarefa agendada, que pode executar um programa de novo mais tarde. Veja o que ela executa e quem a criou.',
  'Code was put into another running program. Check that program and what started it.': 'Código foi colocado em outro programa em execução. Veja esse programa e o que o iniciou.',
  'A script or shell ran a command. Read the command line and check that the user expected it.': 'Um script ou shell executou um comando. Leia a linha de comando e confirme se o usuário esperava isso.',
  'Logs or files were removed, maybe to hide what happened. Check what went and who removed it.': 'Logs ou arquivos foram apagados, talvez para esconder o que aconteceu. Veja o que sumiu e quem apagou.',
  'Network traffic that may be a remote-control channel. Check the destination and how often it repeats.': 'Tráfego de rede que pode ser um canal de controle remoto. Veja o destino e com que frequência se repete.',
  'A real account used in an unusual way. Check with the account owner that it was them.': 'Uma conta real usada de um jeito incomum. Confirme com o dono da conta se foi ele.',
  'A file was downloaded onto the host. Check the file and where it came from.': 'Um arquivo foi baixado no host. Veja o arquivo e de onde ele veio.',
  'Many password attempts. Check whether one of them worked.': 'Muitas tentativas de senha. Veja se alguma deu certo.',
  'A public service may have been attacked. Check the request and the server logs.': 'Um serviço público pode ter sido atacado. Veja a requisição e os logs do servidor.',
  'A user opened a file or link that started something. Check the file and what it started.': 'Um usuário abriu um arquivo ou link que iniciou algo. Veja o arquivo e o que ele iniciou.',
  'Files may be being encrypted (ransomware). Escalate now and check the host.': 'Arquivos podem estar sendo criptografados (ransomware). Escale agora e verifique o host.',
  'Backups or shadow copies were deleted, often a step before ransomware. Escalate and check the host.': 'Backups ou cópias de sombra foram apagados, muitas vezes um passo antes do ransomware. Escale e verifique o host.',
  'A new service or system process was created. Check what it runs.': 'Um novo serviço ou processo de sistema foi criado. Veja o que ele executa.',
  'Something set itself to start with the system. Check what it runs.': 'Algo se configurou para iniciar com o sistema. Veja o que ele executa.',
  'A phishing message. Check who else received it and who opened it.': 'Uma mensagem de phishing. Veja quem mais recebeu e quem abriu.',
  'A program was started as a system service. Check what it runs and who started it.': 'Um programa foi iniciado como serviço do sistema. Veja o que ele executa e quem o iniciou.',
  'A detection rule matched this activity. Check whether the user or the owner of the host expected it.': 'Uma regra de detecção bateu com esta atividade. Confirme se o usuário ou o dono do host esperava isso.',
  // ---- The 3D room: the most used windows (hunt console, investigation, menus, header, timeline)
  '// HUNT MODE': '// MODO HUNT',
  'HUNT MODE': 'MODO HUNT',
  'Searches and lookups': 'Buscas e consultas',
  'STANDARD SEARCHES · ATT&CK': 'BUSCAS PADRÃO · ATT&CK',
  'LOOKUP': 'CONSULTA',
  'IP address': 'Endereço IP', 'User': 'Usuário', 'Process': 'Processo', 'Domain': 'Domínio',
  'Search ▶': 'Buscar ▶',
  'Close case…': 'Fechar caso…',
  'Cases…': 'Casos…',
  '+ Note': '+ Nota',
  'Timeline': 'Linha do tempo',
  'Report': 'Relatório',
  'Clear graph': 'Limpar grafo',
  'NOTE FOR THE CASE': 'NOTA PARA O CASO',
  'Save note': 'Salvar nota',
  'type the note, then Enter': 'digite a nota e tecle Enter',
  'New case': 'Novo caso',
  'no case open': 'nenhum caso aberto',
  'CASE': 'CASO',
  'Choose a playbook': 'Escolher um playbook',
  'No playbook in this investigation ▸': 'Nenhum playbook nesta investigação ▸',
  '// PLAYBOOK WORKFLOW': '// FLUXO DO PLAYBOOK',
  'PREVIEW': 'PRÉVIA', 'STOPPED': 'PARADO', 'FINISHED': 'CONCLUÍDO',
  'A playbook is the step-by-step guide for this kind of alert. Start one and its steps appear here as a flowchart: what to search, what to decide, what to do and what to write.': 'Um playbook é o guia passo a passo para este tipo de alerta. Comece um e os passos aparecem aqui como fluxograma: o que buscar, o que decidir, o que fazer e o que escrever.',
  '◀ Back': '◀ Voltar',
  'Console: searches, notes': 'Console: buscas, notas',
  '◀ Exit Hunt mode': '◀ Sair do modo Hunt',
  '✕ Hide': '✕ Ocultar',
  '▲ earlier': '▲ antes', '▼ later': '▼ depois',
  'Add and show hunt options': 'Adicionar e mostrar opções de hunt',
  'Add an indicator to the graph': 'Adicionar um indicador ao grafo',
  '// ADD INDICATOR': '// ADICIONAR INDICADOR',
  'Back to the current step': 'Voltar ao passo atual',
  'Collecting context from the SIEMs…': 'Coletando contexto dos SIEMs…',
  'Collecting the device, user and indicator context…': 'Coletando o contexto de dispositivo, usuário e indicador…',
  'device, user and indicator context from the SIEMs': 'contexto de dispositivo, usuário e indicador dos SIEMs',
  'drag here to move': 'arraste aqui para mover',
  'Every step is in the case journal, the timeline and the report.': 'Cada passo fica no diário do caso, na linha do tempo e no relatório.',
  'Hunt mode and a case': 'Modo Hunt e um caso',
  '// HUNT OPTIONS': '// OPÇÕES DE HUNT',
  '// INDICATOR DETAILS': '// DETALHES DO INDICADOR',
  '// INDICATORS': '// INDICADORES',
  'Investigation': 'Investigação',
  '// INVESTIGATION': '// INVESTIGAÇÃO',
  'IOC = same indicator · IOA = same technique': 'IOC = mesmo indicador · IOA = mesma técnica',
  'No alert on the wall names it.': 'Nenhum alerta da parede cita este indicador.',
  'No matching records in the searched window.': 'Nenhum registro no intervalo buscado.',
  'No other alert shares an indicator or a technique with this investigation.': 'Nenhum outro alerta compartilha indicador ou técnica com esta investigação.',
  'No playbooks on the gateway yet (playbooks/ or the content repository).': 'Ainda não há playbooks no gateway (playbooks/ ou o repositório de conteúdo).',
  'Nothing found in the searched window.': 'Nada encontrado no intervalo buscado.',
  'nothing yet': 'nada ainda',
  'Open Hunt mode': 'Abrir o modo Hunt',
  'Open this alert': 'Abrir este alerta',
  'Or start from a standard search:': 'Ou comece por uma busca padrão:',
  'Pick an alert or an entity': 'Escolha um alerta ou uma entidade',
  'Selecting an alert lists its indicators here; tap one for hunt options.': 'Selecionar um alerta lista os indicadores aqui; toque em um para ver opções de hunt.',
  'no playbook matches this alert': 'nenhum playbook corresponde a este alerta',
  '// PIVOT': '// PIVÔ',
  'Playbook finished.': 'Playbook concluído.', 'Playbook finished': 'Playbook concluído',
  'Reload': 'Recarregar',
  '// RESULTS': '// RESULTADOS',
  'Running the search on the gateway…': 'Executando a busca no gateway…',
  'Run stopped': 'Execução parada',
  'Run the hunt': 'Executar o hunt',
  'Run the hunt and continue': 'Executar o hunt e continuar',
  'Save conclusion': 'Salvar conclusão',
  'Save the case report': 'Salvar o relatório do caso',
  'SCOPE': 'ESCOPO',
  'Search failed': 'A busca falhou',
  'Searching…': 'Buscando…',
  'Skip step': 'Pular passo',
  'Start this playbook': 'Iniciar este playbook',
  'Tap an indicator for hunt options.': 'Toque em um indicador para ver opções de hunt.',
  'Tap one to see its hunt options.': 'Toque em um para ver as opções de hunt.',
  'This run was stopped: the playbook changed.': 'Esta execução foi parada: o playbook mudou.',
  'Triage': 'Triagem', '// TRIAGE': '// TRIAGEM',
  'Triage this alert': 'Fazer a triagem deste alerta',
  'Which indicator?': 'Qual indicador?',
  'Write the conclusion…': 'Escreva a conclusão…',
  'Write the note…': 'Escreva a nota…',
  'Wide ⇔': 'Largo ⇔', 'Narrow': 'Estreito',
  'Loading hunt options…': 'Carregando opções de hunt…',
  '− Remove from graph': '− Remover do grafo',
  'Add to this investigation': 'Adicionar a esta investigação',
  'its indicators join the graph and the alert joins the case': 'os indicadores entram no grafo e o alerta entra no caso',
  'Investigate it on its own': 'Investigar à parte',
  'new focus and a new case': 'novo foco e novo caso',
  'Show it on the wall': 'Mostrar na parede',
  'leaves the investigation': 'sai da investigação',
  'All related alerts: alert history ▸': 'Todos os relacionados: histórico de alertas ▸',
  'the investigation panel lists them with what they share': 'o painel da investigação lista os alertas e o que compartilham',
  'OPEN ALERTS': 'ALERTAS ABERTOS',
  'LINES: LAST 60 MIN': 'LINHAS: ÚLTIMOS 60 MIN',
  'NEW CRITICAL': 'NOVO CRÍTICO',
  '○ NO SOURCE CONFIGURED': '○ NENHUMA ORIGEM CONFIGURADA',
  'PAGE': 'PÁGINA',
  'live': 'ao vivo', 'syncing': 'sincronizando', 'reconnecting': 'reconectando', 'connecting': 'conectando',
  '// CASE TIMELINE': '// LINHA DO TEMPO DO CASO',
  'No case open': 'Nenhum caso aberto',
  'ALERTS': 'ALERTAS', 'EVENTS': 'EVENTOS', 'HUNTS': 'HUNTS', 'STEPS': 'PASSOS',
  'Open or create a case in the Hunt mode console; its alerts, hunts and notes appear here in time order.': 'Abra ou crie um caso no console do modo Hunt; os alertas, hunts e notas aparecem aqui em ordem de tempo.',
  'ACKNOWLEDGED': 'ASSUMIDO', 'ESCALATED': 'ESCALADO', 'CLOSED': 'FECHADO',
  '// ALERT DETAIL': '// DETALHE DO ALERTA', '// PRIORITY QUEUE': '// FILA DE PRIORIDADE',
  'Select an alert to see its details.': 'Selecione um alerta para ver os detalhes.',
  'No open alerts. Select an alert to see its details.': 'Nenhum alerta aberto. Selecione um alerta para ver os detalhes.',
  'Process activity': 'Atividade de processos',
  'Hunt mode shortcuts': 'Atalhos do modo Hunt',
  'Playbook': 'Playbook', 'Console': 'Console',
  "Write a note in the case (the console's box takes it)": 'Escrever uma nota no caso (a caixa do console recebe a nota)',
  'Save the case report on the gateway': 'Salvar o relatório do caso no gateway',
  'Show the case timeline': 'Mostrar a linha do tempo do caso',
  'Choose or follow a playbook': 'Escolher ou seguir um playbook',
  'Turn to the console: standard searches, lookups, notes and cases': 'Virar para o console: buscas padrão, consultas, notas e casos',
  'Click to dismiss': 'Clique para fechar', 'Searches': 'Buscas', 'Alert history': 'Histórico de alertas', 'Pick one to start it': 'Escolha um para iniciar',
  'Empty the hunt graph (the case keeps its searches)': 'Esvaziar o grafo do hunt (o caso mantém as buscas)',
  'Every alert related to the one under investigation, with what they share': 'Todos os alertas relacionados ao investigado, com o que têm em comum',
  'Close the case (or put the investigation away)': 'Fechar o caso (ou guardar a investigação)',
  'Investigate an alert first: its alert history opens beside the graph': 'Investigue um alerta primeiro: o histórico dele abre ao lado do grafo',
  'Open or create a case first': 'Abra ou crie um caso primeiro',
  'Pale wall = simulated room (desktop preview)': 'Parede clara = sala simulada (prévia no desktop)',
  'Tap a marker: its details appear here and its indicators light up in the graph.': 'Toque em um marcador: os detalhes aparecem aqui e os indicadores acendem no grafo.',
  'ENTITY GRAPH': 'GRAFO DE ENTIDADES',
  'RESULT': 'RESULTADO', 'TYPE': 'TIPO', 'DESTINATION': 'DESTINO', 'PORT': 'PORTA', 'USER': 'USUÁRIO', 'PARENT': 'PAI', 'PROCESS': 'PROCESSO',
};

const agoPt = (text) => text
  .replace(/\b(\d+) min ago\b/g, 'há $1 min').replace(/\b(\d+) h ago\b/g, 'há $1 h').replace(/\b(\d+) d ago\b/g, 'há $1 d')
  .replace(/· now$/, '· agora');

/**
 * Sentences that carry data (an alert title, a count, a file name): [pattern, replacement]. Applied
 * in order to a sentence that is not in PT; the data in between stays as it is.
 */
const PATTERNS = [
  // Toolbar status
  [/^(Training · )?(\d+) open alerts?/, (m, training, n) => `${training ? 'Treinamento · ' : ''}${n} alertas abertos`],
  [/ · oldest untaken /, ' · mais antigo sem dono: '],
  [/ · filter: (all|high|critical)/, (m, level) => ` · filtro: ${{ all: 'todas', high: 'alta e crítica', critical: 'só crítica' }[level]}`],
  [/, closed hidden/, ', fechados ocultos'],
  [/ · source: /, ' · origem: '],
  [/: error\b/g, ': erro'],
  [/ · (live|syncing|reconnecting|connecting|snapshot unavailable)$/, (m, state) => ` · ${{ live: 'ao vivo', syncing: 'sincronizando', reconnecting: 'reconectando', connecting: 'conectando', 'snapshot unavailable': 'resumo indisponível' }[state]}`],
  // Triage actions (triage-actions.js)
  [/^(Acknowledged|Escalated|Closed|Reopened): /, (m, word) => `${{ Acknowledged: 'Assumido', Escalated: 'Escalado', Closed: 'Fechado', Reopened: 'Reaberto' }[word]}: `],
  [/(\d+) repeats? of /, (m, n) => `${n} ${n === '1' ? 'repetição' : 'repetições'} de `],
  [/ · verdict pending \(add it in the triage log\)/, ' · veredito pendente (inclua no registro de triagem)'],
  [/ · verdict pending/, ' · veredito pendente'],
  [/ · (\d+) changed elsewhere, left as they are/, ' · $1 mudaram em outro lugar e ficaram como estão'],
  [/ · Undo reverts it$/, ' · Desfazer reverte'],
  [/^Undone just now: (.+) is (open|acknowledged|escalated|closed) again$/, (m, title, status) => `Desfeito agora: ${title} voltou a ${STATUS_PT[status]}`],
  // Other messages
  [/^Report saved on the gateway: /, 'Relatório salvo no gateway: '],
  [/^Text size (\d+)%$/, 'Tamanho do texto $1%'],
  [/^(\d+) new alert\(s\)$/, '$1 alerta(s) novo(s)'],
  [/^Showing (critical only|high and critical) · tap (CRITICAL|HIGH) again for all$/, (m, what, level) => `Mostrando ${what === 'critical only' ? 'só crítica' : 'alta e crítica'} · toque em ${level} de novo para ver todas`],
  // Triage log summary (triage-dialog.js)
  [/^(\d+) shown · (\d+) to complete · (\d+) in the log/, '$1 mostradas · $2 a completar · $3 no registro'],
  [/ · (\d+) hidden by "Show" \(choose Everything to see them\)/, ' · $1 ocultas por "Mostrar" (escolha Tudo para ver)'],
  [/^Could not load the triage log: /, 'Não foi possível carregar o registro de triagem: '],
  // Detail panel, drawn part (alert-facts.js detailRows, alert-canvas.js)
  [/^(.*UTC) · (now|\d+ (?:min|h|d) ago)$/, (m, when, rel) => `${when} · ${agoPt(`· ${rel}`).slice(2)}`],
  [/^(\d+) alerts, first (.+) · actions apply to all$/, (m, n, rel) => `${n} alertas, o primeiro ${agoPt(rel)} · as ações valem para todos`],
  [/^(acknowledged|escalated|closed)( by )?/, (m, status, by) => `${STATUS_PT[status]}${by ? ' por ' : ''}`],
  [/^\+(\d+) more$/, '+$1 a mais'],
  [/: (\d+) other open alerts?$/, (m, n) => `: ${n} outro${n === '1' ? '' : 's'} alerta${n === '1' ? '' : 's'} aberto${n === '1' ? '' : 's'}`],
  [/ {2}· {2}RISK (\d+)$/, '  ·  RISCO $1'],
  // The room (cards, queue, header, timeline, menus)
  [/^(\d+) (min|h|d) ago · (.+)$/, (m, n, unit, rest) => `há ${n} ${unit} · ${STATUS_PT[rest] || rest}`],
  [/^now · (.+)$/, (m, rest) => `agora · ${STATUS_PT[rest] || rest}`],
  [/^first (\d+) (min|h|d) ago$/, 'primeiro há $1 $2'],
  [/^OLDEST UNTAKEN (.+) · (\d+) OPEN$/, 'MAIS ANTIGO SEM DONO $1 · $2 ABERTOS'],
  [/^(\d+) event\(s\) · drag the title to move$/, '$1 evento(s) · arraste o título para mover'],
  [/^OTHER ALERTS WITH (.+)$/, 'OUTROS ALERTAS COM $1'],
  [/^⚠ In (\d+) other alerts? · investigate$/, (m, n) => `⚠ Em ${n} outro${n === '1' ? '' : 's'} alerta${n === '1' ? '' : 's'} · investigar`],
  [/^⚠ (\d+) other alerts?$/, (m, n) => `⚠ ${n} outro${n === '1' ? '' : 's'} alerta${n === '1' ? '' : 's'}`],
  [/^in (\d+) other alerts?$/, (m, n) => `em ${n} outro${n === '1' ? '' : 's'} alerta${n === '1' ? '' : 's'}`],
  [/^(\d+) hunts · (\d+) notes$/, '$1 hunts · $2 notas'],
  [/^CASE · /, 'CASO · '],
  [/^ALERT HISTORY · (\d+) related \((\d+) open\)$/, 'HISTÓRICO DE ALERTAS · $1 relacionados ($2 abertos)'],
  [/^(.+): (\d+) row\(s\)$/, '$1: $2 linha(s)'],
  [/^(\d+) hosts? · (\d+) users? · (\d+) indicators?$/, (m, h, u, i) => `${h} host${h === '1' ? '' : 's'} · ${u} usuário${u === '1' ? '' : 's'} · ${i} indicador${i === '1' ? '' : 'es'}`],
  [/^Case: /, 'Caso: '],
  [/^Start: /, 'Iniciar: '],
  [/^HUNT MODE · /, 'MODO HUNT · '],
  [/^\+(\d+) more in the desktop inspector$/, '+$1 a mais no painel de detalhes do desktop'],
  [/^\/\/ PLAYBOOK WORKFLOW · (PREVIEW|STOPPED|FINISHED|STEP (\d+)) · (\d+) done$/, (m, st, step, done) => `// FLUXO DO PLAYBOOK · ${step ? `PASSO ${step}` : { PREVIEW: 'PRÉVIA', STOPPED: 'PARADO', FINISHED: 'CONCLUÍDO' }[st]} · ${done} feitos`],
];

const squash = (text) => String(text ?? '').replace(/\s+/g, ' ').trim();

/** `text` in the chosen language (English is returned as it is). */
export function t(text, to = lang()) {
  if (to !== 'pt-BR' || !text) return text;
  const key = squash(text);
  if (PT[key]) return PT[key];
  let out = key;
  for (const [pattern, replacement] of PATTERNS) out = out.replace(pattern, replacement);
  return out === key ? text : out;
}

// ---- The page ---------------------------------------------------------------------------------

const ATTRS = ['title', 'aria-label', 'placeholder', 'data-caption'];
const SKIP = new Set(['SCRIPT', 'STYLE', 'CODE', 'KBD', 'TEXTAREA', 'CANVAS']);
const original = new WeakMap(); // node -> its English text; element -> { attr: English value }
const shown = new WeakMap(); // node -> the text this module last wrote; element -> { attr: value }

function textNode(node, to) {
  const now = node.nodeValue;
  const wrote = shown.get(node);
  const english = wrote != null && now === wrote ? original.get(node) : now; // the page wrote new text
  if (!squash(english)) return;
  const next = to === 'pt-BR' ? t(english, to) : english;
  if (next === english) { original.delete(node); shown.delete(node); if (now !== english) node.nodeValue = english; return; }
  const lead = english.match(/^\s*/)[0], trail = english.match(/\s*$/)[0];
  const value = lead + next + trail;
  original.set(node, english); shown.set(node, value);
  if (now !== value) node.nodeValue = value;
}

function attributes(element, to) {
  for (const name of ATTRS) {
    if (!element.hasAttribute?.(name)) continue;
    const now = element.getAttribute(name);
    const wrote = shown.get(element)?.[name];
    const english = wrote != null && now === wrote ? original.get(element)?.[name] : now;
    const next = to === 'pt-BR' ? t(english, to) : english;
    original.set(element, { ...original.get(element), [name]: english });
    shown.set(element, { ...shown.get(element), [name]: next });
    if (now !== next) element.setAttribute(name, next);
  }
}

/** Translate `root` and everything under it to the chosen language (or back to English). */
export function translateDom(root, to = lang()) {
  if (!root) return;
  if (root.nodeType === 3) { if (!SKIP.has(root.parentNode?.nodeName)) textNode(root, to); return; }
  if (root.nodeType !== 1 && root.nodeType !== 9) return;
  if (root.nodeType === 1) { if (SKIP.has(root.nodeName)) return; attributes(root, to); }
  for (const child of [...root.childNodes]) translateDom(child, to);
}

let observer = null;
/** Translate the page now and whatever it writes later. */
export function watchPage(doc = globalThis.document, to = lang()) {
  if (!doc?.body) return;
  setLang(to);
  if (doc.documentElement) doc.documentElement.lang = to === 'pt-BR' ? 'pt-BR' : 'en';
  translateDom(doc.body, to);
  if (observer || typeof MutationObserver !== 'function') return;
  observer = new MutationObserver((records) => {
    if (lang() !== 'pt-BR') return;
    for (const record of records) {
      if (record.type === 'characterData') translateDom(record.target);
      else if (record.type === 'attributes') { if (!SKIP.has(record.target.nodeName)) attributes(record.target, lang()); }
      else for (const node of record.addedNodes) translateDom(node);
    }
  });
  observer.observe(doc.body, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ATTRS });
}
