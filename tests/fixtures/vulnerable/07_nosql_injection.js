// Vulnerable: MongoDB $where clause with user parameter
function findUserByQuery(db, req, res) {
  const code = req.query.filter;
  db.collection('users').find({
    $where: code
  }).toArray((err, users) => {
    res.json(users);
  });
}
