import { createExternalStore, useExternalStore } from "./desktopStore";
import type {
  CapabilityStateResult,
  ConnectionRecord,
  DesktopSettings,
  ExtensionCatalogResult,
  McpCatalogResult,
  ModelCatalogState,
  ModelDescriptor,
  ProviderChoice,
} from "../protocol";

export type SettingsMcpStoreState = {
  settingsSection: string;
  availableModels: ModelDescriptor[];
  modelCatalogState: ModelCatalogState;
  connectedProviders: ConnectionRecord[];
  activeConnectionId: string | null;
  providerChoices: ProviderChoice[];
  parallelWorkersEnabled: boolean;
  permissionMode: DesktopSettings["permission_mode"];
  extensionCatalog: ExtensionCatalogResult | null;
  mcpCatalog: McpCatalogResult | null;
  capabilityState: CapabilityStateResult | null;
};

const initialSettingsMcpState: SettingsMcpStoreState = {
  settingsSection: "General",
  availableModels: [],
  modelCatalogState: "UNAVAILABLE",
  connectedProviders: [],
  activeConnectionId: null,
  providerChoices: [],
  parallelWorkersEnabled: true,
  permissionMode: "Ask every time",
  extensionCatalog: null,
  mcpCatalog: null,
  capabilityState: null,
};

export const settingsMcpStore = createExternalStore<SettingsMcpStoreState>(initialSettingsMcpState);

export function useSettingsMcpStore(): SettingsMcpStoreState {
  return useExternalStore(settingsMcpStore);
}

export function resetSettingsMcpStore(): void {
  settingsMcpStore.setState(initialSettingsMcpState);
}
