const state = {
  modules: [],
  questions: [],
  filtered: [],
  currentIndex: 0,
  progress: JSON.parse(localStorage.getItem('aipc-r002-progress') || '{}')
};

const elements = {
  tabs: [...document.querySelectorAll('.mode-tab')],
  views: [...document.querySelectorAll('.view')],
  moduleGrid: document.querySelector('#module-grid'),
  dialog: document.querySelector('#module-dialog'),
  dialogOrder: document.querySelector('#dialog-order'),
  dialogTitle: document.querySelector('#dialog-title'),
  dialogContent: document.querySelector('#dialog-content'),
  closeDialog: document.querySelector('#close-dialog'),
  levelFilter: document.querySelector('#level-filter'),
  questionId: document.querySelector('#question-id'),
  questionLevel: document.querySelector('#question-level'),
  questionModule: document.querySelector('#question-module'),
  questionPrompt: document.querySelector('#question-prompt'),
  founderAnswer: document.querySelector('#founder-answer'),
  revealAnswer: document.querySelector('#reveal-answer'),
  nextQuestion: document.querySelector('#next-question'),
  answerPanel: document.querySelector('#answer-panel'),
  canonicalAnswer: document.querySelector('#canonical-answer'),
  questionSources: document.querySelector('#question-sources'),
  selfCheck: [...document.querySelectorAll('.self-check button')],
  progressValue: document.querySelector('#progress-value'),
  progressBar: document.querySelector('#progress-bar'),
  resetProgress: document.querySelector('#reset-progress')
};

const escapeHtml = (value) => value.replace(/[&<>'"]/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' })[char]);

function switchMode(mode) {
  elements.tabs.forEach((tab) => tab.classList.toggle('active', tab.dataset.mode === mode));
  elements.views.forEach((view) => view.classList.toggle('active', view.id === `${mode}-view`));
}

function renderModules() {
  elements.moduleGrid.innerHTML = state.modules.map((module) => `
    <button class="module-card" data-module-id="${escapeHtml(module.id)}" type="button">
      <span class="number">MODULE ${String(module.order).padStart(2, '0')}</span>
      <h3>${escapeHtml(module.title)}</h3>
      <p>${escapeHtml(module.definition)}</p>
      <span class="open">Open scenario and founder check</span>
    </button>`).join('');
  elements.moduleGrid.querySelectorAll('.module-card').forEach((card) => card.addEventListener('click', () => openModule(card.dataset.moduleId)));
}

function openModule(moduleId) {
  const module = state.modules.find((item) => item.id === moduleId);
  if (!module) return;
  elements.dialogOrder.textContent = `Module ${String(module.order).padStart(2, '0')}`;
  elements.dialogTitle.textContent = module.title;
  const sections = [
    ['Why it exists', module.why],
    ['Concrete scenario', module.example],
    ['What it is not', module.not],
    ['Where it lives', module.where],
    ['Normal failure', module.failure],
    ['Adversarial rehearsal', module.adversarial],
    ['Founder check', module.founderCheck],
    ['Canonical answer', module.canonicalAnswer]
  ];
  elements.dialogContent.innerHTML = sections.map(([title, text]) => `<section><h3>${escapeHtml(title)}</h3><div>${escapeHtml(text)}</div></section>`).join('') +
    `<section><h3>Canonical anchors</h3><ul>${module.sourceAnchors.map((source) => `<li>${escapeHtml(source)}</li>`).join('')}</ul></section>`;
  elements.dialog.showModal();
}

function applyFilter() {
  const level = elements.levelFilter.value;
  state.filtered = level === 'all' ? state.questions : state.questions.filter((question) => question.level === level);
  state.currentIndex = 0;
  renderQuestion();
}

function renderQuestion() {
  if (!state.filtered.length) return;
  const question = state.filtered[state.currentIndex % state.filtered.length];
  elements.questionId.textContent = question.id;
  elements.questionLevel.textContent = question.level.replaceAll('-', ' ');
  elements.questionModule.textContent = question.moduleTitle;
  elements.questionPrompt.textContent = question.prompt;
  elements.founderAnswer.value = '';
  elements.answerPanel.hidden = true;
  elements.revealAnswer.textContent = 'Reveal canonical answer';
  elements.nextQuestion.textContent = 'Skip for now';
}

function revealAnswer() {
  const question = state.filtered[state.currentIndex % state.filtered.length];
  elements.canonicalAnswer.textContent = question.canonicalAnswer;
  elements.questionSources.innerHTML = question.sourceAnchors.map((source) => `<li>${escapeHtml(source)}</li>`).join('');
  elements.answerPanel.hidden = false;
  elements.revealAnswer.textContent = 'Answer revealed';
  elements.nextQuestion.textContent = 'Next question';
}

function nextQuestion() {
  state.currentIndex = (state.currentIndex + 1) % state.filtered.length;
  renderQuestion();
}

function saveAssessment(result) {
  const question = state.filtered[state.currentIndex % state.filtered.length];
  state.progress[question.id] = { result, reviewedAt: new Date().toISOString() };
  localStorage.setItem('aipc-r002-progress', JSON.stringify(state.progress));
  updateProgress();
  nextQuestion();
}

function updateProgress() {
  const completed = Object.keys(state.progress).filter((id) => state.questions.some((question) => question.id === id)).length;
  elements.progressValue.textContent = `${completed} / ${state.questions.length || 100}`;
  elements.progressBar.style.width = `${state.questions.length ? (completed / state.questions.length) * 100 : 0}%`;
}

async function initialize() {
  const [conceptResponse, questionResponse] = await Promise.all([fetch('/concepts.json'), fetch('/questions.json')]);
  if (!conceptResponse.ok || !questionResponse.ok) throw new Error('Learning content could not be loaded.');
  const concepts = await conceptResponse.json();
  const bank = await questionResponse.json();
  state.modules = concepts.modules.sort((a, b) => a.order - b.order);
  state.questions = bank.questions;
  state.filtered = state.questions;
  renderModules();
  renderQuestion();
  updateProgress();
}

elements.tabs.forEach((tab) => tab.addEventListener('click', () => switchMode(tab.dataset.mode)));
elements.closeDialog.addEventListener('click', () => elements.dialog.close());
elements.levelFilter.addEventListener('change', applyFilter);
elements.revealAnswer.addEventListener('click', revealAnswer);
elements.nextQuestion.addEventListener('click', nextQuestion);
elements.selfCheck.forEach((button) => button.addEventListener('click', () => saveAssessment(button.dataset.result)));
elements.resetProgress.addEventListener('click', () => {
  if (!window.confirm('Reset all locally stored rehearsal progress?')) return;
  state.progress = {};
  localStorage.removeItem('aipc-r002-progress');
  updateProgress();
});

initialize().catch((error) => {
  elements.moduleGrid.innerHTML = `<p role="alert">${escapeHtml(error.message)}</p>`;
});
