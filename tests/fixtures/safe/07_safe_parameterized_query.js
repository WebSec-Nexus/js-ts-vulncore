// Safe: Parameterized query placeholders preventing SQL injection
function findUserById(pool, userId, cb) {
  pool.query('SELECT id, username FROM users WHERE id = ?', [userId], cb);
}
