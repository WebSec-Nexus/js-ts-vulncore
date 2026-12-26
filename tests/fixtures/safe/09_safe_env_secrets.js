// Safe: Secrets read dynamically from environment variables
const config = {
  awsKey: process.env.AWS_ACCESS_KEY_ID,
  awsSecret: process.env.AWS_SECRET_ACCESS_KEY,
  jwtSecret: process.env.JWT_SECRET
};
module.exports = config;
