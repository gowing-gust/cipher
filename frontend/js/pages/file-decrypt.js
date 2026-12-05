import { createFileJob } from "../components/filejob.js";

export const title = "Decrypt file";

export function render(root) {
  return createFileJob(root, { kind: "decrypt" });
}
