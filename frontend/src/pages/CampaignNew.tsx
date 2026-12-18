import Alert from "@cloudscape-design/components/alert";
import Button from "@cloudscape-design/components/button";
import Container from "@cloudscape-design/components/container";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Form from "@cloudscape-design/components/form";
import FormField from "@cloudscape-design/components/form-field";
import Header from "@cloudscape-design/components/header";
import Input from "@cloudscape-design/components/input";
import Multiselect from "@cloudscape-design/components/multiselect";
import Select from "@cloudscape-design/components/select";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Tiles from "@cloudscape-design/components/tiles";
import Toggle from "@cloudscape-design/components/toggle";
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { AttackPath, Campaign, Connection } from "../api/types";
import { useApi } from "../api/useApi";
import { errorText, useFlash } from "../app/context";
import { NeedsLogin } from "./Validation";

export default function CampaignNew() {
  const connections = useApi<Connection[]>("/api/connections");
  const paths = useApi<AttackPath[]>("/api/paths");
  const nav = useNavigate();
  const flash = useFlash();

  const [title, setTitle] = useState("");
  const [connectionId, setConnectionId] = useState<string>("");
  const [mode, setMode] = useState<"manual" | "agentic">("manual");
  const [live, setLive] = useState(true);
  const [techniques, setTechniques] = useState<string[]>([]);
  const [pathLabels, setPathLabels] = useState<string[]>([]);
  const [ttl, setTtl] = useState("24");
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState<string[]>([]);
  const [tried, setTried] = useState(false);

  const usable = (connections.data ?? []).filter((c) => c.mode === "validation" || c.sandbox);
  const conn = usable.find((c) => c.id === connectionId);
  const techniqueOptions = useMemo(() => (conn?.scope.techniques ?? []).map((t) => ({ value: t, label: t })), [conn]);

  const titleError = tried && title.trim().length < 3 ? "At least 3 characters" : "";
  const connError = tried && !conn ? "Pick a connection" : "";
  const techError = tried && live && techniques.length === 0 ? "A live campaign needs at least one technique" : "";
  const ttlNum = Number(ttl);
  const ttlError = tried && (!Number.isInteger(ttlNum) || ttlNum < 1 || ttlNum > 168) ? "1 to 168 hours" : "";

  const submit = async () => {
    setTried(true);
    if (title.trim().length < 3 || !conn || (live && !techniques.length) || !Number.isInteger(ttlNum) || ttlNum < 1 || ttlNum > 168) return;
    setBusy(true);
    setRefused([]);
    try {
      const c = await api.post<Campaign>("/api/campaigns", {
        title: title.trim(), connectionId, mode, live, techniques, paths: pathLabels, ttlHours: ttlNum,
      });
      flash.push({ type: "success", header: "Campaign requested", content: `${c.id}: an approver has to approve it before a session can start.` });
      nav("/validation/campaigns");
    } catch (e) {
      if (e instanceof ApiError && e.reasons.length) setRefused(e.reasons);
      else flash.push({ type: "error", header: "Could not request the campaign", content: errorText(e) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <NeedsLogin>
      <ContentLayout header={<Header variant="h1" description="What may be tested, where, how and until when. A different person approves it.">Request a campaign</Header>}>
        <form onSubmit={(e) => { e.preventDefault(); submit(); }}>
          <Form
            actions={<SpaceBetween size="xs" direction="horizontal">
              <Button variant="link" formAction="none" onClick={() => nav("/validation/campaigns")}>Cancel</Button>
              <Button variant="primary" loading={busy}>Request campaign</Button>
            </SpaceBetween>}
            errorText={refused.length ? "The scope policy refused this campaign" : undefined}
          >
            <SpaceBetween size="l">
              {refused.length > 0 && <Alert type="error" header="Refused">{refused.map((r) => <div key={r}>{r}</div>)}</Alert>}
              <Container header={<Header variant="h2">Campaign</Header>}>
                <SpaceBetween size="l">
                  <FormField label="Title" errorText={titleError}>
                    <Input value={title} onChange={(e) => setTitle(e.detail.value)} placeholder="Escape to host from the goat workloads" />
                  </FormField>
                  <FormField label="Connection" description="The cluster or account the sandbox may reach" errorText={connError}>
                    <Select
                      selectedOption={conn ? { value: conn.id, label: conn.name, description: conn.id } : null}
                      onChange={(e) => { setConnectionId(e.detail.selectedOption.value ?? ""); setTechniques([]); }}
                      options={usable.map((c) => ({ value: c.id, label: c.name, description: `${c.id} · ${c.type}` }))}
                      placeholder="Choose a connection"
                      statusType={connections.loading ? "loading" : "finished"}
                      empty="No connection allows validation"
                    />
                  </FormField>
                  <FormField label="Mode">
                    <Tiles
                      value={mode}
                      onChange={(e) => setMode(e.detail.value as "manual" | "agentic")}
                      items={[
                        { value: "manual", label: "Manual", description: "You type console commands in the web terminal (launch T1611 --live)." },
                        { value: "agentic", label: "Agentic", description: "The red-team agent works through the tools; you watch and can Stop." },
                      ]}
                    />
                  </FormField>
                  <FormField label="Live" description="Live runs the techniques in the cluster. Off: read-only checks only.">
                    <Toggle checked={live} onChange={(e) => setLive(e.detail.checked)}>{live ? "Live" : "Read-only"}</Toggle>
                  </FormField>
                </SpaceBetween>
              </Container>
              <Container header={<Header variant="h2" description="Only what the connection's scope allows can be chosen">Scope</Header>}>
                <SpaceBetween size="l">
                  <FormField label="Techniques" errorText={techError}>
                    <Multiselect
                      selectedOptions={techniques.map((t) => ({ value: t, label: t }))}
                      onChange={(e) => setTechniques(e.detail.selectedOptions.map((o) => o.value!))}
                      options={techniqueOptions}
                      placeholder={conn ? "Choose techniques" : "Choose a connection first"}
                      disabled={!conn}
                      filteringType="auto"
                      tokenLimit={6}
                    />
                  </FormField>
                  <FormField label="Attack paths to prove" description="Optional: the paths this campaign sets out to prove">
                    <Multiselect
                      selectedOptions={pathLabels.map((l) => ({ value: l, label: l }))}
                      onChange={(e) => setPathLabels(e.detail.selectedOptions.map((o) => o.value!))}
                      options={(paths.data ?? []).map((p) => ({ value: p.label, label: p.label, description: `${p.names[0]} → ${p.names[p.names.length - 1]}` }))}
                      placeholder="Choose paths"
                      filteringType="auto"
                      tokenLimit={6}
                    />
                  </FormField>
                  <FormField label="Valid for (hours)" description="Sessions stop when the campaign expires. At most 7 days." errorText={ttlError}>
                    <Input type="number" value={ttl} onChange={(e) => setTtl(e.detail.value)} />
                  </FormField>
                </SpaceBetween>
              </Container>
            </SpaceBetween>
          </Form>
        </form>
      </ContentLayout>
    </NeedsLogin>
  );
}
