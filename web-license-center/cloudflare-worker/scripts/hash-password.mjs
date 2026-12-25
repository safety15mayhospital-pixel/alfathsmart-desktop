#!/usr/bin/env node
import { pbkdf2Sync, randomBytes } from "node:crypto";
import { createInterface } from "node:readline/promises";
import { stdin, stdout } from "node:process";
const rl = createInterface({ input: stdin, output: stdout, terminal: true });
try {
  const password = await rl.question("كلمة مرور مركز التفعيل (14 حرفًا على الأقل): ");
  if (Buffer.byteLength(password, "utf8") < 14) throw new Error("كلمة المرور يجب ألا تقل عن 14 بايت.");
  const salt = randomBytes(16);
  const rounds = 310000;
  const digest = pbkdf2Sync(password, salt, rounds, 32, "sha256");
  process.stdout.write("pbkdf2-sha256$" + rounds + "$" + salt.toString("base64") + "$" + digest.toString("base64") + "\n");
} finally { rl.close(); }
