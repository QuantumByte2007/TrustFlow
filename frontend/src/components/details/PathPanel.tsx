import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Spinner from "@cloudscape-design/components/spinner";
import { useNavigate } from "react-router-dom";
import type { AttackPath } from "../../api/types";
import { useApi } from "../../api/useApi";
import { usePanel, usePanelTitle } from "../../app/context";
import { EdgeStatusIndicator, pct, TierStatus } from "../format";
import { EdgeLink, NodeLink } from "./common";

/** One attack path, step by step. */
export default function PathPanel({ pathKey }: { pathKey: string }) {
  const { data } = useApi<AttackPath[]>("/api/paths");
  const nav = useNavigate();
  const { close } = usePanel();
  const p = data?.find((x) => x.key === pathKey);
  usePanelTitle(p ? `Path ${p.label}: ${p.names[0]} → ${p.names[p.names.length - 1]}` : undefined);
  if (!data) return <Spinner />;
  if (!p) return <Box>This path is not in the current snapshot.</Box>;
  return (
    <SpaceBetween size="m">
      <KeyValuePairs
        columns={3}
        items={[
          { label: "Tier", value: <TierStatus tier={p.tier} /> },
          { label: "Likelihood", value: pct(p.likelihood) },
          { label: "Steps", value: String(p.hops.length) },
        ]}
      />
      <ol className="tf-steps">
        {p.hops.map((h, i) => (
          <li key={h.edge}>
            <div className="tf-step-node"><NodeLink id={h.from} name={p.names[i]} /></div>
            <div className="tf-step-edge">
              <EdgeLink id={h.edge}>{h.kind}</EdgeLink>
              <span className="tf-step-meta"><EdgeStatusIndicator status={h.status} /> · {pct(h.p)}
                {h.attack.length > 0 && <> · {h.attack.join(", ")}</>}</span>
            </div>
          </li>
        ))}
        <li className="tf-step-last">
          <div className="tf-step-node"><NodeLink id={p.nodes[p.nodes.length - 1]} name={p.names[p.names.length - 1]} /></div>
        </li>
      </ol>
      <Button iconName="share" onClick={() => { close(); nav(`/paths/${encodeURIComponent(p.key)}`); }}>
        Open on the graph
      </Button>
    </SpaceBetween>
  );
}
