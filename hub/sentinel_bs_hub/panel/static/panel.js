(() => {
  const warning = () => document.querySelector('.refresh-warning');
  const showWarning = () => {
    const node = warning();
    if (node) node.hidden = false;
  };
  const clearWarning = () => {
    const node = warning();
    if (node) node.hidden = true;
  };

  document.body.addEventListener('htmx:responseError', showWarning);
  document.body.addEventListener('htmx:sendError', showWarning);
  document.body.addEventListener('htmx:timeout', showWarning);
  document.body.addEventListener('htmx:afterRequest', (event) => {
    if (event.detail && event.detail.successful) clearWarning();
  });
})();
