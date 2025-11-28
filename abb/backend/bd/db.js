import pkg from "pg";
const { Pool } = pkg;

const pool = new Pool({
  host: "localhost",
  user: "postgres",
  password: "keVin10021504",
  database: "pistolet",
  port: 5432
});

export default pool;
