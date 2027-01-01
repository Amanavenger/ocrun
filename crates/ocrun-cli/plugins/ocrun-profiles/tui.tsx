/** @jsxImportSource @opentui/solid */
import { Plugin } from "@opencode/plugin/tui";
import { createSignal, onCleanup } from "solid-js";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  editProfiles, importLocalProfile, isValidProfileName, normalizePrefix, readNotices,
  readRawState, removeLocalProfile, withStateLock, writeFileAtomic,
} from "./state.ts";

function resolveProfilesDir(): string {
  const fromEnv = process.env.OCRUN_PROFILES_DIR;
  if (fromEnv && fromEnv.length > 0) {
    return fromEnv;
  }
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(currentDir, "../../../../../profiles");
}

function readEnabled(profilesDir: string): boolean {
  try {
    return readRawState(profilesDir)?.enabled === true;
  } catch {
    return false;
  }
}

function consumeNotices(profilesDir: string, since: number): string | null {
  const file = path.join(profilesDir, ".last-notice.json");
  if (!fs.existsSync(file)) return null;
  try {
    return withStateLock(profilesDir, () => {
      const pending = readNotices(file).filter((n) => n.ts >= since);
      fs.unlinkSync(file);
      if (!pending.length) return null;
      if (pending.length > 1 && pending.every((n) => n.model)) {
        return `Missing profiles: ${pending.map((n) => n.model).join(", ")}\nAdd one with: ocrun profile set <model> <path-to-md>`;
      }
      return pending.map((n) => n.message).join("\n");
    });
  } catch {}
  return null;
}

function toggleStateAtomic(profilesDir: string): boolean {
  return withStateLock(profilesDir, () => {
    const current = readRawState(profilesDir) ?? { enabled: false, mappings: {} };
    const next = { ...current, enabled: current.enabled !== true };
    writeFileAtomic(profilesDir, "state.json", JSON.stringify(next, null, 2) + "\n");
    return next.enabled;
  });
}

function remotePaths(remote: Record<string, any> | undefined): Set<string> {
  return new Set([
    ...Object.values<string>(remote?.mappings ?? {}),
    ...Object.values<string>(remote?.pins ?? {}),
    ...Object.keys(remote?.files ?? {}),
  ]);
}

export default Plugin.define({
  id: "ocrun.profiles.tui",
  setup(ctx) {
    const profilesDir = resolveProfilesDir();
    const manage = async () => {
      const dialog = ctx.ui.dialog;
      if (typeof dialog?.select !== "function" || typeof dialog?.prompt !== "function") {
        ctx.ui.toast.show({
          title: "ocrun profiles", variant: "error",
          message: "This host lacks dialog.select or dialog.prompt. Use /ocprofile or update OpenCode.",
        });
        return;
      }
      try {
        const state = readRawState(profilesDir) ?? {};
        const remote = state.remote;
        const model = ctx.ui.model?.current?.();
        const current = model && normalizePrefix(`${model.providerID}/${model.modelID}`);
        const prefixes = new Set([
          ...Object.keys(state.mappings ?? {}),
          ...Object.keys(remote?.pins ?? {}),
          ...Object.keys(remote?.mappings ?? {}),
        ]);
        if (current) prefixes.delete(current);
        const target = await dialog.select({
          title: "Model prefix",
          options: [
            ...(current ? [{ title: `Current model: ${current}`, value: current }] : []),
            ...[...prefixes].sort().map((value) => ({ title: value, value })),
            { title: "Custom model prefix...", value: "" },
          ],
        });
        if (target == null) return;
        const raw = target || await dialog.prompt({ title: "Custom model prefix" });
        if (raw == null) return;
        const prefix = normalizePrefix(raw);
        const options = [{ title: "Add local .md file...", value: "add", category: "Actions" }];
        if (Object.hasOwn(state.mappings ?? {}, prefix)) {
          options.push({ title: "Remove local mapping", value: "remove", category: "Actions" });
        }
        if (Object.hasOwn(remote?.pins ?? {}, prefix)) {
          options.push({ title: "Unpin remote mapping", value: "unpin", category: "Actions" });
        }
        const files = fs.existsSync(profilesDir) ? fs.readdirSync(profilesDir, { withFileTypes: true }) : [];
        for (const file of files) {
          if (file.isFile() && /\.md$/i.test(file.name) && isValidProfileName(file.name.slice(0, -3))) {
            options.push({ title: file.name, value: `local:${file.name}`, category: "Local" });
          }
        }
        for (const rel of [...remotePaths(remote)].sort()) {
          options.push({ title: rel, value: `remote:${rel}`, category: "Remote" });
        }
        const choice = await dialog.select({ title: `Profile for ${prefix}`, options });
        if (choice == null) return;
        let message: string;
        if (choice === "add") {
          const file = await dialog.prompt({ title: "Local .md file path", placeholder: "~/profiles/model.md" });
          if (file == null) return;
          message = importLocalProfile(profilesDir, ctx.location?.directory ?? process.cwd(), file, prefix);
        } else if (choice === "remove") {
          message = removeLocalProfile(profilesDir, prefix);
        } else if (choice.startsWith("local:")) {
          message = importLocalProfile(profilesDir, profilesDir, choice.slice(6), prefix);
        } else {
          message = editProfiles(profilesDir, (latest) => {
            const r = latest.remote;
            if (!r || r.repo !== remote.repo || r.ref !== remote.ref || r.manifestPath !== remote.manifestPath) {
              throw new Error("Profile repository changed. Reopen the manager.");
            }
            if (choice === "unpin") {
              if (r.pins?.[prefix] !== remote.pins[prefix]) throw new Error("Remote pin changed. Reopen the manager.");
              delete r.pins[prefix];
              return `Unpinned ${prefix}`;
            }
            const rel = choice.slice(7);
            if (!remotePaths(r).has(rel)) throw new Error("Remote index changed. Reopen the manager.");
            r.pins = { ...r.pins, [prefix]: rel };
            const note = Object.hasOwn(latest.mappings, prefix) ? " (local mapping takes precedence)" : "";
            return `Pinned ${prefix} -> ${rel}${note}`;
          });
        }
        ctx.ui.toast.show({ title: "ocrun profiles", message, variant: "success" });
      } catch (err) {
        ctx.ui.toast.show({ title: "ocrun profiles", message: String(err), variant: "error" });
      }
    };
    const [enabled, setEnabled] = createSignal(readEnabled(profilesDir));
    const since = Date.now() - 5_000;
    const refresh = () => {
      setEnabled(readEnabled(profilesDir));
      const message = consumeNotices(profilesDir, since);
      if (message) {
        ctx.ui.toast.show({
          title: "ocrun profiles",
          message,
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
              id: "ocrun.profiles.manage",
              title: "Manage ocrun profiles",
              group: "Session",
              palette: true,
              run: manage,
            },
            {
              id: "ocrun.profiles.toggle",
              title: "Toggle ocrun profiles",
              description: "Toggle per-model instruction profiles on or off",
              group: "Session",
              palette: true,
              run() {
                let next: boolean;
                try {
                  next = toggleStateAtomic(profilesDir);
                } catch (err) {
                  ctx.ui.toast.show({ title: "ocrun profiles", message: String(err), variant: "error" });
                  return;
                }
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
