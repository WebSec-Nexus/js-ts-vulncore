// Vulnerable: Nested dynamic bracket assignment without prototype guard
function deepMerge(target, key1, key2, value) {
  target[key1][key2] = value;
  return target;
}
module.exports = { deepMerge };
