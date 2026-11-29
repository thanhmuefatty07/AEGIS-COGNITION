import { createExternalStore, useExternalStore } from "./desktopStore";
import type {
  ProjectRecord,
  SourceSnapshot,
  WorkspaceChangesResult,
  WorkspaceDiffResult,
  WorkspaceFileResult,
  WorkspaceSnapshot,
} from "../protocol";
import type { WorkspaceGraph } from "../workspace_graph";

export type WorkspaceStoreState = {
  workspace: WorkspaceSnapshot | null;
  projects: ProjectRecord[];
  activeProjectId: string | null;
  workspaceGraph: WorkspaceGraph | null;
  sourceSnapshot: SourceSnapshot | null;
  selectedFile: string | null;
  selectedFileContent: WorkspaceFileResult | null;
  workspaceChanges: WorkspaceChangesResult | null;
  selectedChangePath: string | null;
  selectedChangeDiff: WorkspaceDiffResult | null;
  graphLoading: boolean;
  graphError: string | null;
};

const initialWorkspaceState: WorkspaceStoreState = {
  workspace: null,
  projects: [],
  activeProjectId: null,
  workspaceGraph: null,
  sourceSnapshot: null,
  selectedFile: null,
  selectedFileContent: null,
  workspaceChanges: null,
  selectedChangePath: null,
  selectedChangeDiff: null,
  graphLoading: false,
  graphError: null,
};

export const workspaceStore = createExternalStore<WorkspaceStoreState>(initialWorkspaceState);

export function useWorkspaceStore(): WorkspaceStoreState {
  return useExternalStore(workspaceStore);
}

export function resetWorkspaceStore(): void {
  workspaceStore.setState(initialWorkspaceState);
}
