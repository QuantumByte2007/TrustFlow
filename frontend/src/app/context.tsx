import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, ApiError } from "../api/client";
import type { Me, ProjectInfo, ProjectSummary } from "../api/types";
import { useApi } from "../api/useApi";

// ---- the workspace and the project being looked at (ADR 0007) ------------------------------------------------

export const ProjectContext = createContext<ProjectInfo | undefined>(undefined);
export const useProject = () => useContext(ProjectContext);

interface Workspace {
  name: string;
  projects: ProjectSummary[];
  current: ProjectSummary | undefined;
  switchTo: (id: string) => void;
  reload: () => void;
}
export const WorkspaceContext = createContext<Workspace>({
  name: "TrustFlow", projects: [], current: undefined, switchTo: () => {}, reload: () => {},
});
export const useWorkspace = () => useContext(WorkspaceContext);

// ---- who is logged in (only when the server runs with validation sessions) -----------------------------

interface Auth {
  me: Me | null;            // null = not logged in
  ready: boolean;
  enabled: boolean;         // the server has login and sessions switched on
  login: (member: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  can: (role: string) => boolean;
}
const AuthContext = createContext<Auth>({
  me: null, ready: true, enabled: false, login: async () => {}, logout: async () => {}, can: () => false,
});
export const useAuth = () => useContext(AuthContext);

export function AuthProvider({ enabled, children }: { enabled: boolean; children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [ready, setReady] = useState(!enabled);
  useEffect(() => {
    if (!enabled) return;
    api.get<Me>("/api/me").then(setMe, () => setMe(null)).finally(() => setReady(true));
  }, [enabled]);
  const login = useCallback(async (member: string, password: string) => {
    setMe(await api.post<Me>("/api/login", { member, password }));
  }, []);
  const logout = useCallback(async () => {
    await api.post("/api/logout");
    setMe(null);
  }, []);
  const can = useCallback((role: string) => !!me?.roles.includes(role), [me]);
  const value = useMemo(() => ({ me, ready, enabled, login, logout, can }), [me, ready, enabled, login, logout, can]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

// ---- the panel on the right (or at the bottom for a terminal): the detail of what was clicked ----------

export type Detail =
  | { type: "node"; id: string }
  | { type: "edge"; id: string }
  | { type: "path"; key: string }
  | { type: "custom"; title: string; body: ReactNode; position?: "side" | "bottom"; key: string };

interface Panel {
  detail: Detail | null;
  show: (d: Detail) => void;
  close: () => void;
}
export const PanelContext = createContext<Panel>({ detail: null, show: () => {}, close: () => {} });
export const usePanel = () => useContext(PanelContext);

// ---- the help panel (the "Info" links open it) ------------------------------------------------------------

interface Help {
  content: ReactNode | null;
  open: (content: ReactNode) => void;
}
export const HelpContext = createContext<Help>({ content: null, open: () => {} });
export const useHelp = () => useContext(HelpContext);

// ---- small helper for pages that need the project's data ---------------------------------------------------

export function useProjectInfo(load = true) {
  return useApi<ProjectInfo>(load ? "/api/project" : null);
}

export function errorText(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  return e instanceof Error ? e.message : String(e);
}

// ---- notifications at the top of the page (Flashbar) ---------------------------------------------------------

export interface Flash { id: string; type: "success" | "error" | "info" | "warning"; header?: string; content: ReactNode }
interface Flashes { items: Flash[]; push: (f: Omit<Flash, "id">) => void; dismiss: (id: string) => void }
export const FlashContext = createContext<Flashes>({ items: [], push: () => {}, dismiss: () => {} });
export const useFlash = () => useContext(FlashContext);

// ---- the panel's title, set by the panel's content once its data is loaded -------------------------------------

export const PanelTitleContext = createContext<(title: string) => void>(() => {});
export function usePanelTitle(title: string | undefined) {
  const set = useContext(PanelTitleContext);
  useEffect(() => {
    if (title) set(title);
  }, [title, set]);
}
