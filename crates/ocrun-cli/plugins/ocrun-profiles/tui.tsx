/** @jsxImportSource @opentui/solid */
import { Plugin } from "@opencode/plugin/tui";
import { createSignal, onCleanup } from "solid-js";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

function resolveProfilesDir(): string {
  const fromEnv = process.env.OCRUN_PROFILES_DIR;
  if (fromEnv && fromEnv.length > 0) {
    return fromEnv;
  }
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(currentDir, "../../../../../profiles");
}

function readRawState(profilesDir: string): Record<string, any> {
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(profilesDir, "state.json"), "utf8"));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed;
    }
  } catch {}
  return { enabled: false, mappings: {} };
}

function readEnabled(profilesDir: string): boolean {
  return readRawState(profilesDir).enabled === true;
}

function readLastNotice(profilesDir: string): { id: string; message: string; ts: number } | null {
  try {
    const parsed = JSON.parse(fs.readFileSync(path.join(profilesDir, ".last-notice.json"), "utf8"));
    if (
      parsed &&
      typeof parsed === "object" &&
      typeof parsed.id === "string" &&
      parsed.id.length > 0 &&
      typeof parsed.message === "string" &&
      parsed.message.length > 0
    ) {
      return {
        id: parsed.id,
        message: parsed.message,
        ts: typeof parsed.ts === "number" ? parsed.ts : 0,
      };
    }
  } catch {}
  return null;
}

function writeFileAtomic(targetDir: string, targetName: string, body: string): void {
  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
  const target = path.join(targetDir, targetName);
  const tmp = path.join(
    targetDir,
    `.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(6).toString("hex")}`,
  );
  fs.writeFileSync(tmp, body, { encoding: "utf8", mode: 0o600, flag: "wx" });
  try {
    fs.chmodSync(tmp, 0o600);
    fs.renameSync(tmp, target);
    fs.chmodSync(target, 0o600);
  } catch (err) {
    try {
      fs.unlinkSync(tmp);
    } catch {}
    throw err;
  }
}

function toggleStateAtomic(profilesDir: string): boolean {
  const current = readRawState(profilesDir);
  const next = { ...current, enabled: current.enabled !== true };
  if (!next.mappings || typeof next.mappings !== "object" || Array.isArray(next.mappings)) {
    next.mappings = {};
  }
  writeFileAtomic(profilesDir, "state.json", JSON.stringify(next, null, 2) + "\n");
  return next.enabled;
}

export default Plugin.define({
  id: "ocrun.profiles.tui",
  setup(ctx) {
    const profilesDir = resolveProfilesDir();
    const [enabled, setEnabled] = createSignal(readEnabled(profilesDir));
    const initialNotice = readLastNotice(profilesDir);
    let lastShownNoticeId: string | null =
      initialNotice && initialNotice.ts < Date.now() - 5_000 ? initialNotice.id : null;
    const refresh = () => {
      setEnabled(readEnabled(profilesDir));
      const notice = readLastNotice(profilesDir);
      if (notice && notice.id !== lastShownNoticeId) {
        lastShownNoticeId = notice.id;
        ctx.ui.toast.show({
          title: "ocrun profiles",
          message: notice.message,
          variant: "warning",
        });
      }
    };
    const timer = setInterval(refresh, 1000);
    onCleanup(() => clearInterval(timer));

    const Badge = () => (
      <box flexShrink={0} paddingLeft={1}>
        <text
          fg={
            enabled()
              ? (ctx.theme.text.feedback?.success?.base ?? ctx.theme.text.base)
              : ctx.theme.text.muted
          }
        >
          {enabled() ? "Profiles: ON" : "Profiles: OFF"}
        </text>
      </box>
    );

    // Mount only in prompt.footer.status; opencode v2.7.0 mounts both home.footer.status and
    // prompt.footer.status simultaneously on the empty home screen.
    ctx.ui.slot({ append: "prompt.footer.status", render: Badge });
    ctx.ui.slot({
      append: "app",
      render() {
        return ctx.keymap.layer(() => ({
          mode: "global",
          commands: [
            {
              id: "ocrun.profiles.toggle",
              title: "Toggle ocrun profiles",
              description: "Toggle per-model instruction profiles on or off",
              group: "Session",
              palette: true,
              run() {
                const next = toggleStateAtomic(profilesDir);
                setEnabled(next);
                ctx.ui.toast.show({
                  title: "ocrun profiles",
                  message: next ? "Profiles: ON" : "Profiles: OFF",
                  variant: "info",
                });
              },
            },
          ],
        }));
      },
    });
  },
});
