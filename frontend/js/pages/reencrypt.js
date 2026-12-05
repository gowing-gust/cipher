import { createFileJob } from "../components/filejob.js";

export const title = "Re-encrypt a file";

// Key rotation and password changes for existing files: produces a new, verified encrypted copy.
export function render(root) {
  return createFileJob(root, { kind: "reencrypt" });
}
