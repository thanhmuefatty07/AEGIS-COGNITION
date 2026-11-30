import { AegisBrandMark, CapabilityIcon } from "../capability-icons";

export type IconName =
  | "plus"
  | "chevron-left"
  | "chevron-right"
  | "chevron-down"
  | "sidebar"
  | "search"
  | "sessions"
  | "folder"
  | "new-project"
  | "branch"
  | "extensions"
  | "workflow"
  | "settings"
  | "panel"
  | "more"
  | "cpu"
  | "spark"
  | "layers"
  | "blocks"
  | "skill"
  | "utilities"
  | "terminal"
  | "radio"
  | "attach"
  | "arrow-up"
  | "arrow-down"
  | "check"
  | "activity"
  | "map"
  | "mic"
  | "files"
  | "circle"
  | "external"
  | "sun"
  | "bell"
  | "plug"
  | "new-chat"
  | "shield"
  | "sliders"
  | "bot"
  | "keyboard"
  | "file"
  | "server"
  | "globe"
  | "download"
  | "info"
  | "refresh"
  | "sort"
  | "clock"
  | "minimize"
  | "maximize"
  | "restore"
  | "close"
  | "aegis"
  | "chat"
  | "models"
  | "memory"
  | "subagents"
  | "image"
  | "trash";

export function Icon({
  name,
  size = 16,
  state,
}: {
  name: IconName;
  size?: 12 | 14 | 16 | 18;
  state?: "idle" | "active" | "loading";
}) {
  return <CapabilityIcon name={name} size={size} state={state} />;
}

export function AegisBrandLogo() {
  return <AegisBrandMark size={20} />;
}
