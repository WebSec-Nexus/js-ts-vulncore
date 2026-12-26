// Safe: DOMPurify sanitization before innerHTML rendering
import DOMPurify from 'dompurify';

function renderUserGreeting() {
  const params = new URLSearchParams(location.search);
  const name = params.get('name') || '';
  const cleanHtml = DOMPurify.sanitize('Hello ' + name);
  document.getElementById('greeting').innerHTML = cleanHtml;
}
