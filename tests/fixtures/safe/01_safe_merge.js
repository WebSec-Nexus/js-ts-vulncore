// Safe: Prototype pollution guard with __proto__ check
function safeMerge(target, key1, key2, value) {
  if (key1 === '__proto__' || key1 === 'constructor' || key2 === '__proto__' || key2 === 'constructor') {
    throw new Error('Forbidden key');
  }
  if (Object.hasOwn(target, key1)) {
    target[key1][key2] = value;
  }
  return target;
}
module.exports = { safeMerge };
