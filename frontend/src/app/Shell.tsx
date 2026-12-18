import AppLayout from "@cloudscape-design/components/app-layout";
import BreadcrumbGroup from "@cloudscape-design/components/breadcrumb-group";
import Flashbar from "@cloudscape-design/components/flashbar";
import HelpPanel from "@cloudscape-design/components/help-panel";
import SideNavigation, { type SideNavigationProps } from "@cloudscape-design/components/side-navigation";
import SplitPanel from "@cloudscape-design/components/split-panel";
import TopNavigation from "@cloudscape-design/components/top-navigation";
import { useCallback, useMemo, useState, type ReactNode } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import EdgePanel from "../components/details/EdgePanel";
import NodePanel from "../components/details/NodePanel";
import PathPanel from "../components/details/PathPanel";
import {
  FlashContext, HelpContext, PanelContext, PanelTitleContext, useAuth, useProject, useWorkspace,
  type Detail, type Flash,
} from "./context";

const TITLES: Record<string, string> = {
  "": "Dashboard", paths: "Attack paths", graph: "Exposure map", remediation: "Remediation",
  validation: "Validation", campaigns: "Campaigns", sessions: "Sessions", playbook: "Playbook", new: "Request",
  findings: "Findings", settings: "Settings", connections: "Connections", team: "Team", login: "Sign in",
  projects: "Projects",
};

const DEFAULT_HELP = (
  <HelpPanel header={<h2>TrustFlow</h2>}>
    <p>
      TrustFlow answers one question for a running system: what can an attacker actually reach, what is it worth,
      and what is the cheapest change that stops it?
    </p>
    <p>Click any row, node or edge to see its details on the right. The <b>Info</b> links explain each page.</p>
  </HelpPanel>
);

/** A path key (node ids joined by ">") reads as "ENTRY → … → JEWEL". */
function crumb(p: string): string {
  const ids = p.split(">");
  return ids.length > 1 ? `${ids[0]} → ${ids[ids.length - 1]}` : p;
}

export default function Shell({ children }: { children: ReactNode }) {
  const nav = useNavigate();
  const loc = useLocation();
  const project = useProject();
  const workspace = useWorkspace();
  const auth = useAuth();

  const [detail, setDetail] = useState<Detail | null>(null);
  const [panelOpen, setPanelOpen] = useState(false);
  const [panelTitle, setPanelTitle] = useState("");
  const [position, setPosition] = useState<"side" | "bottom">("side");
  const [help, setHelp] = useState<ReactNode>(null);
  const [helpOpen, setHelpOpen] = useState(false);
  const [flashes, setFlashes] = useState<Flash[]>([]);

  const show = useCallback((d: Detail) => {
    setDetail(d);
    setPanelOpen(true);
    setPanelTitle(d.type === "custom" ? d.title : d.type === "path" ? "Attack path" : d.type === "edge" ? "Edge" : "Node");
    setPosition(d.type === "custom" && d.position ? d.position : "side");
  }, []);
  const close = useCallback(() => setPanelOpen(false), []);
  const panel = useMemo(() => ({ detail, show, close }), [detail, show, close]);

  const helpCtx = useMemo(() => ({
    content: help,
    open: (c: ReactNode) => { setHelp(c); setHelpOpen(true); },
  }), [help]);

  const flashCtx = useMemo(() => ({
    items: flashes,
    push: (f: Omit<Flash, "id">) => {
      const id = `${Date.now()}-${Math.random()}`;
      setFlashes((xs) => [...xs.slice(-3), { ...f, id }]);
      if (f.type === "success" || f.type === "info") {
        window.setTimeout(() => setFlashes((xs) => xs.filter((x) => x.id !== id)), 6000);
      }
    },
    dismiss: (id: string) => setFlashes((xs) => xs.filter((x) => x.id !== id)),
  }), [flashes]);

  const parts = loc.pathname.split("/").filter(Boolean);
  const crumbs = [{ text: workspace.current?.name ?? project?.name ?? "TrustFlow", href: "/" }].concat(
    parts.map((p, i) => ({
      text: TITLES[p] ?? crumb(decodeURIComponent(p)),
      href: "/" + parts.slice(0, i + 1).join("/"),
    })),
  );

  const items: SideNavigationProps.Item[] = [
    { type: "link", text: "Projects", href: "/projects", info: <span>{workspace.projects.length}</span> },
    { type: "divider" },
    { type: "link", text: "Dashboard", href: "/" },
    {
      type: "section", text: "Exposure", items: [
        { type: "link", text: "Attack paths", href: "/paths" },
        { type: "link", text: "Exposure map", href: "/graph" },
        { type: "link", text: "Remediation", href: "/remediation" },
      ],
    },
    {
      type: "section", text: "Validation", items: [
        { type: "link", text: "Campaigns", href: "/validation/campaigns" },
        { type: "link", text: "Sessions", href: "/validation/sessions" },
        { type: "link", text: "Playbook", href: "/validation/playbook" },
        { type: "link", text: "Findings", href: "/findings" },
      ],
    },
    {
      type: "section", text: "Settings", items: [
        { type: "link", text: "Connections", href: "/settings/connections" },
        { type: "link", text: "Team", href: "/settings/team" },
      ],
    },
  ];
  const active = "/" + parts.slice(0, parts[0] === "validation" || parts[0] === "settings" ? 2 : 1).join("/");

  const follow = (e: CustomEvent<{ href: string; external?: boolean }>) => {
    if (e.detail.external) return;
    e.preventDefault();
    nav(e.detail.href);
  };

  return (
    <FlashContext.Provider value={flashCtx}>
      <HelpContext.Provider value={helpCtx}>
        <PanelContext.Provider value={panel}>
          <PanelTitleContext.Provider value={setPanelTitle}>
            <div id="tf-top" style={{ position: "sticky", top: 0, zIndex: 1002 }}>
              <TopNavigation
                identity={{ href: "/", title: "TrustFlow", logo: { src: "/favicon.svg", alt: "TrustFlow" }, onFollow: (e) => { e.preventDefault(); nav("/"); } }}
                utilities={[
                  {
                    type: "menu-dropdown",
                    text: workspace.current ? workspace.current.name : "No project",
                    description: `Workspace ${workspace.name}`,
                    iconName: "folder",
                    items: [
                      {
                        id: "projects", text: "Switch project", items: workspace.projects.map((p) => ({
                          id: `p:${p.id}`, text: p.name, checked: p.id === workspace.current?.id, itemType: "checkbox" as const,
                          secondaryText: p.scanned ? `${p.paths} paths` : "not scanned",
                        })),
                      },
                      { id: "all", text: "All projects" },
                    ],
                    onItemClick: (e: CustomEvent<{ id: string }>) => {
                      setPanelOpen(false); setDetail(null);
                      if (e.detail.id === "all") nav("/projects");
                      else if (e.detail.id.startsWith("p:")) workspace.switchTo(e.detail.id.slice(2));
                    },
                  },
                  ...(auth.enabled
                    ? auth.me
                      ? [{
                        type: "menu-dropdown" as const,
                        text: auth.me.name,
                        description: auth.me.roles.join(", "),
                        iconName: "user-profile" as const,
                        items: [{ id: "signout", text: "Sign out" }],
                        onItemClick: async (e: CustomEvent<{ id: string }>) => {
                          if (e.detail.id === "signout") { setPanelOpen(false); setDetail(null); await auth.logout(); nav("/login"); }
                        },
                      }]
                      : [{ type: "button" as const, text: "Sign in", iconName: "user-profile" as const, onClick: () => nav("/login") }]
                    : []),
                ]}
              />
            </div>
            <AppLayout
              headerSelector="#tf-top"
              navigation={<SideNavigation header={{ text: "TrustFlow", href: "/" }} activeHref={active} items={items} onFollow={follow} />}
              breadcrumbs={<BreadcrumbGroup items={crumbs} onFollow={follow} ariaLabel="Breadcrumbs" />}
              notifications={<Flashbar items={flashes.map((f) => ({
                id: f.id, type: f.type, header: f.header, content: f.content, dismissible: true,
                onDismiss: () => flashCtx.dismiss(f.id),
              }))} />}
              tools={help ?? DEFAULT_HELP}
              toolsOpen={helpOpen}
              onToolsChange={(e) => setHelpOpen(e.detail.open)}
              splitPanel={detail ? (
                <SplitPanel header={panelTitle} closeBehavior="hide">
                  {detail.type === "node" && <NodePanel key={detail.id} id={detail.id} />}
                  {detail.type === "edge" && <EdgePanel key={detail.id} id={detail.id} />}
                  {detail.type === "path" && <PathPanel key={detail.key} pathKey={detail.key} />}
                  {detail.type === "custom" && <div key={detail.key}>{detail.body}</div>}
                </SplitPanel>
              ) : undefined}
              splitPanelOpen={!!detail && panelOpen}
              onSplitPanelToggle={(e) => setPanelOpen(e.detail.open)}
              splitPanelPreferences={{ position }}
              onSplitPanelPreferencesChange={(e) => setPosition(e.detail.position)}
              splitPanelSize={position === "side" ? 520 : 380}
              content={children}
            />
          </PanelTitleContext.Provider>
        </PanelContext.Provider>
      </HelpContext.Provider>
    </FlashContext.Provider>
  );
}
