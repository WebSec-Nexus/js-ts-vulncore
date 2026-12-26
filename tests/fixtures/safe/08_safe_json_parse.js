// Safe: Standard JSON.parse without unsafe eval or unserialize gadgets
function parseUserProfile(jsonString) {
  try {
    return JSON.parse(jsonString);
  } catch {
    return null;
  }
}
