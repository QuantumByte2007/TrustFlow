import Alert from "@cloudscape-design/components/alert";
import Box from "@cloudscape-design/components/box";
import Spinner from "@cloudscape-design/components/spinner";
import { useCallback, useMemo, useState } from "react";
import { BrowserRouter, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { setProject } from "../api/client";
import type { ProjectSummary, WorkspaceInfo } from "../api/types";
import { useApi } from "../api/useApi";
import CampaignNew from "../pages/CampaignNew";
import Dashboard from "../pages/Dashboard";
import ExposureMap from "../pages/ExposureMap";
import Findings from "../pages/Findings";
import Login from "../pages/Login";
import PathView from "../pages/PathView";
import Paths from "../pages/Paths";
import Playbook from "../pages/Playbook";
import Projects, { NotScanned } from "../pages/Projects";
import Remediation from "../pages/Remediation";
import { Connections, Team } from "../pages/Settings";
import { Campaigns, Sessions } from "../pages/Validation";
import { AuthProvider, ProjectContext, WorkspaceContext, useProjectInfo } from "./context";
import Shell from "./Shell";

const LAST = "trustflow.project";

/** The project to open: ?project= in the address, else the last one used, else the first. */
function choose(projects: ProjectSummary[], wanted: string | null): ProjectSummary | undefined {
  const asked = new URLSearchParams(location.search).get("project");
  for (const id of [wanted, asked, localStorage.getItem(LAST)]) {
    const p = projects.find((x) => x.id === id);
    if (p) return p;
  }
  return projects[0];
}

export default function App() {
  return (
    <BrowserRouter>
      <Workspace />
    </BrowserRouter>
  );
}

function Workspace() {
  const nav = useNavigate();
  const info = useApi<WorkspaceInfo>("/api/workspace");
  const list = useApi<ProjectSummary[]>("/api/projects", 30000);
  const [wanted, setWanted] = useState<string | null>(null);
  const projects = useMemo(() => list.data ?? [], [list.data]);
  const current = choose(projects, wanted);
  setProject(current?.id ?? null);      // before any page below asks the API for anything

  const switchTo = useCallback((id: string) => {
    localStorage.setItem(LAST, id);
    setWanted(id);
    nav("/");
  }, [nav]);
  const ws = useMemo(() => ({
    name: info.data?.name ?? "TrustFlow", projects, current, switchTo, reload: list.reload,
  }), [info.data, projects, current, switchTo, list.reload]);

  const error = info.error ?? list.error;
  if (error) {
    return <Box padding="xxl"><Alert type="error" header="The TrustFlow API is not reachable">{error.message}</Alert></Box>;
  }
  if (!info.data || !list.data) return <Box padding="xxl" textAlign="center"><Spinner size="large" /></Box>;
  return (
    <WorkspaceContext.Provider value={ws}>
      <AuthProvider enabled={info.data.logins}>
        {current
          ? <ProjectScope key={current.id} project={current} />
          : <Shell><Projects /></Shell>}
      </AuthProvider>
    </WorkspaceContext.Provider>
  );
}

/** Everything below is about one project; switching project mounts it again, so no page keeps old data. */
function ProjectScope({ project }: { project: ProjectSummary }) {
  const info = useProjectInfo(project.scanned);
  if (project.scanned && !info.data && !info.error) {
    return <Box padding="xxl" textAlign="center"><Spinner size="large" /></Box>;
  }
  const value = info.data ?? { name: project.name, snapshot: "-", takenAt: "", validation: false, sessions: project.sessions };
  return (
    <ProjectContext.Provider value={value}>
      <Shell>
        <Routes>
          <Route path="/projects" element={<Projects />} />
          <Route path="/login" element={<Login />} />
          {project.scanned ? (
            <>
              <Route path="/" element={<Dashboard />} />
              <Route path="/paths" element={<Paths />} />
              <Route path="/paths/:key" element={<PathView />} />
              <Route path="/graph" element={<ExposureMap />} />
              <Route path="/remediation" element={<Remediation />} />
              <Route path="/validation" element={<Navigate to="/validation/campaigns" replace />} />
              <Route path="/validation/campaigns" element={<Campaigns />} />
              <Route path="/validation/campaigns/new" element={<CampaignNew />} />
              <Route path="/validation/sessions" element={<Sessions />} />
              <Route path="/validation/playbook" element={<Playbook />} />
              <Route path="/findings" element={<Findings />} />
              <Route path="/settings" element={<Navigate to="/settings/connections" replace />} />
              <Route path="/settings/connections" element={<Connections />} />
              <Route path="/settings/team" element={<Team />} />
              <Route path="*" element={<Alert type="warning" header="Page not found">There is nothing at this address.</Alert>} />
            </>
          ) : (
            <Route path="*" element={<NotScanned project={project} />} />
          )}
        </Routes>
      </Shell>
    </ProjectContext.Provider>
  );
}
