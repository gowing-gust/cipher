import { createFileJob } from "../components/filejob.js";

export const title = "Encrypt file";

export function render(root) {
  return createFileJob(root, { kind: "encrypt" });
}
