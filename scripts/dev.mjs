import { spawn } from "node:child_process";

const children = [];
let shuttingDown = false;

function spawnManaged(name, command, args) {
  const child = spawn(command, args, {
    stdio: "inherit",
    env: process.env,
    shell: process.platform === "win32",
  });

  child.on("exit", (code, signal) => {
    if (shuttingDown) {
      return;
    }
    const exitCode = code ?? (signal ? 1 : 0);
    if (exitCode !== 0) {
      console.error(`[dev] ${name} exited unexpectedly (code=${code}, signal=${signal})`);
    }
    shutdown(exitCode);
  });

  child.on("error", (err) => {
    if (shuttingDown) {
      return;
    }
    console.error(`[dev] failed to start ${name}:`, err);
    shutdown(1);
  });

  children.push(child);
  return child;
}

function shutdown(exitCode = 0) {
  if (shuttingDown) {
    return;
  }
  shuttingDown = true;

  for (const child of children) {
    if (!child.killed && child.exitCode === null) {
      child.kill("SIGTERM");
    }
  }

  const forceTimer = setTimeout(() => {
    for (const child of children) {
      if (child.exitCode === null) {
        child.kill("SIGKILL");
      }
    }
    process.exit(exitCode);
  }, 2000);
  forceTimer.unref();

  Promise.allSettled(
    children.map(
      (child) =>
        new Promise((resolve) => {
          if (child.exitCode !== null) {
            resolve();
            return;
          }
          child.once("exit", () => resolve());
        }),
    ),
  ).then(() => {
    clearTimeout(forceTimer);
    process.exit(exitCode);
  });
}

process.on("SIGINT", () => shutdown(0));
process.on("SIGTERM", () => shutdown(0));

spawnManaged("server", process.execPath, ["--watch", "src/server/index.ts"]);
spawnManaged("vite", "npx", ["vite"]);
