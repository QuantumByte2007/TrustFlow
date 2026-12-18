import Alert from "@cloudscape-design/components/alert";
import Box from "@cloudscape-design/components/box";
import Spinner from "@cloudscape-design/components/spinner";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import CampaignNew from "../pages/CampaignNew";
import Dashboard from "../pages/Dashboard";
import ExposureMap from "../pages/ExposureMap";
import Findings from "../pages/Findings";
import Login from "../pages/Login";
import PathView from "../pages/PathView";
import Paths from "../pages/Paths";
import Playbook from "../pages/Playbook";
import Remediation from "../pages/Remediation";
import { Connections, Team } from "../pages/Settings";
import { Campaigns, Sessions } from "../pages/Validation";
import { AuthProvider, ProjectContext, useProjectInfo } from "./context";
import Shell from "./Shell";

export default function App() {
  const project = useProjectInfo();
  if (project.error) {
    return <Box padding="xxl"><Alert type="error" header="The TrustFlow API is not reachable">{project.error.message}</Alert></Box>;
  }
  if (!project.data) return <Box padding="xxl" textAlign="center"><Spinner size="large" /></Box>;
  return (
    <ProjectContext.Provider value={project.data}>
      <AuthProvider enabled={project.data.sessions}>
        <BrowserRouter>
          <Shell>
            <Routes>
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
              <Route path="/login" element={<Login />} />
              <Route path="*" element={<Alert type="warning" header="Page not found">There is nothing at this address.</Alert>} />
            </Routes>
          </Shell>
        </BrowserRouter>
      </AuthProvider>
    </ProjectContext.Provider>
  );
}
