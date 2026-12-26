// Vulnerable: innerHTML assigned from URL location.search
function renderUserGreeting() {
  const params = new URLSearchParams(location.search);
  const name = params.get('name');
  document.getElementById('greeting').innerHTML = 'Hello ' + name;
}
