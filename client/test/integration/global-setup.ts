// Starts the Go test server and provides its base URL to the tests.
import { type ChildProcess, spawn } from "node:child_process";
import { createInterface } from "node:readline";
import type { TestProject } from "vitest/node";

declare module "vitest" {
  export interface ProvidedContext {
    baseUrl: string;
  }
}

let child: ChildProcess | undefined;

export async function setup(project: TestProject): Promise<void> {
  const proc = spawn("go", ["run", "./test/server"], {
    env: { ...process.env, GOWORK: "off", GOFLAGS: "-mod=readonly" },
    stdio: ["pipe", "pipe", "inherit"],
  });
  child = proc;
  const url = await new Promise<string>((resolve, reject) => {
    proc.once("error", reject);
    proc.once("exit", (code) => reject(new Error(`test server exited with ${code}`)));
    if (!proc.stdout) {
      reject(new Error("test server has no stdout"));
      return;
    }
    createInterface({ input: proc.stdout }).on("line", (line) => {
      const m = /^listening (\S+)$/.exec(line);
      if (m?.[1]) resolve(m[1]);
    });
  });
  project.provide("baseUrl", url);
}

export async function teardown(): Promise<void> {
  if (!child || child.exitCode !== null) return;
  const exited = new Promise((resolve) => child?.once("exit", resolve));
  child.stdin?.end();
  await exited;
}
