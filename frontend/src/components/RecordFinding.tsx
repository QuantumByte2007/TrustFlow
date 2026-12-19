import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import FileUpload from "@cloudscape-design/components/file-upload";
import Form from "@cloudscape-design/components/form";
import FormField from "@cloudscape-design/components/form-field";
import Input from "@cloudscape-design/components/input";
import Multiselect from "@cloudscape-design/components/multiselect";
import SegmentedControl from "@cloudscape-design/components/segmented-control";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Textarea from "@cloudscape-design/components/textarea";
import { useMemo, useState } from "react";
import { postForm } from "../api/client";
import type { Graph } from "../api/types";
import { useApi } from "../api/useApi";
import { errorText, useFlash } from "../app/context";

const ATTACK = /^T\d{4}(\.\d{3})?$/;

/**
 * Record a finding by hand: what was tried, whether it worked, the ATT&CK ids and graph edges it is about, and
 * evidence (the terminal's selected lines, pasted text, files). A finding that worked validates the edges it
 * names when they lie on the campaign's paths; the session's recording keeps the rest.
 */
export default function RecordFinding({ sessionId, selection, onDone }:
  { sessionId: string; selection: string; onDone: () => void }) {
  const flash = useFlash();
  const graph = useApi<Graph>("/api/graph");
  const [title, setTitle] = useState("");
  const [verdict, setVerdict] = useState("worked");
  const [attack, setAttack] = useState("");
  const [edges, setEdges] = useState<readonly { value?: string; label?: string }[]>([]);
  const [note, setNote] = useState("");
  const [evidence, setEvidence] = useState("");
  const [files, setFiles] = useState<File[]>([]);
  const [saving, setSaving] = useState(false);
  const [tried, setTried] = useState(false);

  const names = useMemo(() => new Map((graph.data?.nodes ?? []).map((n) => [n.id, n.label])), [graph.data]);
  const options = useMemo(() => [...(graph.data?.edges ?? [])]
    .sort((a, b) => Number(b.paths.length > 0) - Number(a.paths.length > 0) || a.id.localeCompare(b.id))
    .map((e) => ({
      value: e.id, label: `${names.get(e.source) ?? e.source} → ${names.get(e.target) ?? e.target}`,
      description: `${e.kind} · ${e.status}${e.paths.length ? " · on a path" : ""}`, tags: [e.id],
    })), [graph.data, names]);
  const badAttack = attack.split(/[\s,]+/).filter((a) => a && !ATTACK.test(a.toUpperCase()));

  const save = async () => {
    setTried(true);
    if (!title.trim() || badAttack.length) return;
    const form = new FormData();
    form.append("title", title);
    form.append("verdict", verdict);
    form.append("attack", attack);
    form.append("edges", edges.map((e) => e.value).join(" "));
    form.append("note", note);
    form.append("evidenceText", evidence);
    files.forEach((f) => form.append("files", f, f.name));
    setSaving(true);
    try {
      await postForm(`/api/sessions/${encodeURIComponent(sessionId)}/findings`, form);
      flash.push({ type: "success", content: `Finding recorded: ${title}` });
      onDone();
    } catch (e) {
      flash.push({ type: "error", header: "Could not record the finding", content: errorText(e) });
    } finally {
      setSaving(false);
    }
  };

  return (
    <Form actions={<SpaceBetween direction="horizontal" size="xs">
      <Button variant="link" onClick={onDone}>Cancel</Button>
      <Button variant="primary" loading={saving} onClick={save}>Record finding</Button>
    </SpaceBetween>}>
      <SpaceBetween size="s">
        <FormField label="What you found" errorText={tried && !title.trim() ? "A finding needs a title" : undefined}>
          <Input value={title} placeholder="e.g. big-monolith-sa reads every secret in big-monolith"
            onChange={(e) => setTitle(e.detail.value)} />
        </FormField>
        <FormField label="Did it work?">
          <SegmentedControl selectedId={verdict} onChange={(e) => setVerdict(e.detail.selectedId)} options={[
            { id: "worked", text: "Worked" }, { id: "blocked", text: "Blocked" }, { id: "inconclusive", text: "Inconclusive" },
          ]} />
        </FormField>
        <FormField label="ATT&CK techniques" constraintText="e.g. T1552.007 T1611"
          errorText={badAttack.length ? `Not a technique id: ${badAttack.join(", ")}` : undefined}>
          <Input value={attack} onChange={(e) => setAttack(e.detail.value)} />
        </FormField>
        <FormField label="Graph edges it is about"
          description="A finding that worked validates these when they are on the campaign's paths.">
          <Multiselect selectedOptions={edges} onChange={(e) => setEdges(e.detail.selectedOptions)} options={options}
            filteringType="auto" placeholder="Choose edges" loadingText="Loading the graph"
            statusType={graph.loading ? "loading" : "finished"} tokenLimit={3} />
        </FormField>
        <FormField label="Evidence" secondaryControl={
          <Button disabled={!selection} onClick={() => setEvidence((v) => (v ? v + "\n" : "") + selection)}>
            Add terminal selection</Button>}
          description="Select lines in the terminal, then add them here; or paste.">
          <Textarea value={evidence} rows={5} onChange={(e) => setEvidence(e.detail.value)} />
        </FormField>
        <FormField label="Files" description="Screenshots, outputs: up to 10 files of 10 MB each.">
          <FileUpload value={files} onChange={(e) => setFiles(e.detail.value)} multiple showFileSize tokenLimit={4}
            i18nStrings={{
              uploadButtonText: (m) => (m ? "Choose files" : "Choose file"),
              dropzoneText: (m) => (m ? "Drop files" : "Drop file"),
              removeFileAriaLabel: (i) => `Remove file ${i + 1}`,
              limitShowFewer: "Show fewer", limitShowMore: "Show more", errorIconAriaLabel: "Error",
            }} />
        </FormField>
        <FormField label="Note"><Textarea value={note} rows={2} onChange={(e) => setNote(e.detail.value)} /></FormField>
        <Box variant="small" color="text-body-secondary">Recorded in the session, with you as its author.</Box>
      </SpaceBetween>
    </Form>
  );
}
