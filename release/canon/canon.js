(() => {
  const nodes = [...document.querySelectorAll('[data-pt][data-en]')];
  const cards = [...document.querySelectorAll('.card')];
  function locale(value) {
    document.documentElement.lang = value === 'pt' ? 'pt-BR' : 'en-US';
    nodes.forEach(node => { node.textContent = node.dataset[value]; });
    localStorage.setItem('aipc-canon-locale', value);
  }
  document.getElementById('pt').addEventListener('click', () => locale('pt'));
  document.getElementById('en').addEventListener('click', () => locale('en'));
  document.getElementById('search').addEventListener('input', event => {
    const query = event.target.value.toLocaleLowerCase();
    cards.forEach(card => { card.hidden = !card.dataset.search.toLocaleLowerCase().includes(query); });
  });
  locale(localStorage.getItem('aipc-canon-locale') === 'en' ? 'en' : 'pt');
})();
