
// Intent -> known-good packages. This is DepGuard's differentiator:
// not just "is it safe?" but "is it the right package for the job?"
module.exports = {
  "http request client fetch api": ["axios","node-fetch","undici"],
  "http server web framework": ["express","fastify","koa"],
  "date time dates formatting": ["dayjs","date-fns","luxon"],
  "validation schema validate": ["zod","joi","yup","validator"],
  "cli command line args": ["commander","yargs","inquirer"],
  "testing test unit": ["vitest","jest","mocha"],
  "css styling ui framework": ["tailwindcss","bootstrap"],
  "database sql orm": ["prisma","sequelize","mongoose"],
  "auth authentication jwt token": ["jsonwebtoken","passport","bcrypt"],
  "email mail send": ["nodemailer"],
  "uuid unique id": ["uuid","nanoid"],
  "environment env config variables": ["dotenv"],
  "logging logger log": ["winston","pino"],
  "websocket realtime socket": ["socket.io","ws"],
};
