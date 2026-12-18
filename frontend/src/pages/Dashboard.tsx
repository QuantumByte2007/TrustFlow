import BarChart from "@cloudscape-design/components/bar-chart";
import Box from "@cloudscape-design/components/box";
import ColumnLayout from "@cloudscape-design/components/column-layout";
import Container from "@cloudscape-design/components/container";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Grid from "@cloudscape-design/components/grid";
import Header from "@cloudscape-design/components/header";
import LineChart from "@cloudscape-design/components/line-chart";
import Link from "@cloudscape-design/components/link";
import PieChart from "@cloudscape-design/components/pie-chart";
import ProgressBar from "@cloudscape-design/components/progress-bar";
import SpaceBetween from "@cloudscape-design/components/space-between";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Table from "@cloudscape-design/components/table";
import { useNavigate } from "react-router-dom";
import type { Charts, Fixes, HistoryPoint, Overview } from "../api/types";
import { useApi } from "../api/useApi";
import { usePanel } from "../app/context";
import { Effort, num, when } from "../components/format";
import { Await, Info } from "../components/page";

const TIER_COLOURS = { Act: "#d91515", Attend: "#f89256", Track: "#7d8998" };

function Kpi({ label, value, children }: { label: string; value: React.ReactNode; children?: React.ReactNode }) {
  return (
    <div>
      <Box variant="awsui-key-label">{label}</Box>
      <Box variant="awsui-value-large">{value}</Box>
      {children}
    </div>
  );
}

export default function Dashboard() {
  const overview = useApi<Overview>("/api/overview");
  const fixes = useApi<Fixes>("/api/fixes");
  const charts = useApi<Charts>("/api/charts");
  const history = useApi<HistoryPoint[]>("/api/history");
  const nav = useNavigate();
  const { show } = usePanel();

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          info={<Info title="Dashboard">
            <p><b>Exposure</b> sums, over every entry point and crown jewel, the likelihood of the attacker's best
              path times the jewel's value. Lower is better.</p>
            <p><b>Tiers</b>: Act (fix within 7 days), Attend (30 days), Track (90 days), from likelihood and value.</p>
            <p>The <b>cheapest cut</b> is the smallest-effort set of fixes that disconnects every entry point from every
              crown jewel.</p>
          </Info>}
          description={overview.data ? `Snapshot ${overview.data.snapshot}, taken ${when(overview.data.takenAt)}` : undefined}
        >
          Dashboard
        </Header>
      }
    >
      <Await q={overview}>{(o) => (
        <SpaceBetween size="l">
          <Container header={<Header variant="h2">At a glance</Header>}>
            <ColumnLayout columns={4} variant="text-grid">
              <Kpi label="Exposure" value={num(o.exposure)}>
                <ProgressBar value={Math.min(100, (o.exposure / Math.max(o.exposureCeiling, 0.01)) * 100)}
                             additionalInfo={`of ${num(o.exposureCeiling)} if every path were certain`} />
                {o.previous && (
                  <Box variant="small" color={o.exposure > o.previous.exposureBefore ? "text-status-error" : "text-status-success"}>
                    {o.exposure > o.previous.exposureBefore ? "▲" : "▼"} {num(Math.abs(o.exposure - o.previous.exposureBefore))} since {when(o.previous.takenAt)}
                  </Box>
                )}
              </Kpi>
              <Kpi label="Attack paths" value={<Link variant="awsui-value-large" href="/paths" onFollow={(e) => { e.preventDefault(); nav("/paths"); }}>{o.paths}</Link>}>
                <SpaceBetween size="xxxs">
                  <StatusIndicator type="error">{o.tiers.Act} Act</StatusIndicator>
                  <StatusIndicator type="warning">{o.tiers.Attend} Attend</StatusIndicator>
                  <StatusIndicator type="info">{o.tiers.Track} Track</StatusIndicator>
                </SpaceBetween>
              </Kpi>
              <Kpi label="SLA" value={o.sla.counts.VIOLATED > 0 ? <Box variant="awsui-value-large" color="text-status-error">{o.sla.counts.VIOLATED} late</Box> : "On track"}>
                <SpaceBetween size="xxxs">
                  <StatusIndicator type="warning">{o.sla.counts.DUE_SOON} due soon</StatusIndicator>
                  <StatusIndicator type="success">{o.sla.counts.ON_TRACK} on track</StatusIndicator>
                </SpaceBetween>
              </Kpi>
              <Kpi label="Cheapest cut" value={o.minCut.cost == null ? "Not cuttable" : <>{num(o.minCut.cost, 0)} <Box variant="span" fontSize="heading-m" color="text-body-secondary">person-days</Box></>}>
                <Box variant="small">{o.minCut.nodes.length} fixes disconnect every entry from every crown jewel.{" "}
                  <Link variant="secondary" href="/remediation" onFollow={(e) => { e.preventDefault(); nav("/remediation"); }}>See the plan</Link>
                </Box>
              </Kpi>
            </ColumnLayout>
          </Container>

          <Grid gridDefinition={[{ colspan: { default: 12, l: 7 } }, { colspan: { default: 12, l: 5 } }]}>
            <Container header={<Header variant="h2" description="Exposure if the ranked fixes land one after another">Burn-down</Header>}>
              <LineChart
                series={[{ title: "Exposure", type: "line", data: o.projection.map((p, i) => ({ x: i, y: p.exposure })) }]}
                xScaleType="linear"
                xTitle="Fixes applied"
                yTitle="Exposure"
                height={220}
                hideFilter
                hideLegend
                xTickFormatter={(x) => String(x)}
                i18nStrings={{ xTickFormatter: (x) => String(x) }}
                detailPopoverSeriesContent={({ series, y }) => ({ key: series.title, value: num(y) })}
                empty={<Box>No data</Box>}
              />
            </Container>
            <Container header={<Header variant="h2" description="How many steps a sensor would see">Detection coverage</Header>}>
              <PieChart
                data={[
                  { title: "Detected", value: o.detection.yes, color: "#037f0c" },
                  { title: "Not detected", value: o.detection.no, color: "#d91515" },
                  { title: "Untested", value: o.detection.untested, color: "#8d99a8" },
                ].filter((d) => d.value > 0)}
                variant="donut"
                innerMetricValue={String(o.edges)}
                innerMetricDescription="edges"
                hideFilter
                size="medium"
                empty={<Box>No edges</Box>}
              />
            </Container>
          </Grid>

          <Grid gridDefinition={[{ colspan: { default: 12, l: 7 } }, { colspan: { default: 12, l: 5 } }]}>
            <Await q={fixes}>{(f) => (
              <Table
      wrapLines
                header={<Header variant="h2" counter={`(${f.ranking.length})`}
                                actions={<Link href="/remediation" onFollow={(e) => { e.preventDefault(); nav("/remediation"); }}>All fixes</Link>}>
                  Best fixes</Header>}
                items={f.ranking.slice(0, 5)}
                trackBy="node"
                onRowClick={(e) => show({ type: "node", id: e.detail.item.node })}
                columnDefinitions={[
                  { id: "fix", header: "Fix", cell: (r) => r.fix ?? <i>to design ({r.name})</i>, width: 320 },
                  { id: "effort", header: "Effort", cell: (r) => <Effort effort={r.effort} /> },
                  {
                    id: "share", header: "Exposure removed",
                    cell: (r) => <ProgressBar value={r.share * 100} additionalInfo={num(r.deltaExposure)} />,
                  },
                ]}
              />
            )}</Await>
            <Await q={charts}>{(c) => (
              <Container header={<Header variant="h2" description="Paths each team owns, by tier">Paths by owner</Header>}>
                <BarChart
                  series={(["Act", "Attend", "Track"] as const).map((t) => ({
                    title: t, type: "bar" as const, color: TIER_COLOURS[t],
                    data: Object.entries(c.owners).map(([owner, tiers]) => ({ x: owner, y: tiers[t] ?? 0 })),
                  }))}
                  stackedBars
                  horizontalBars
                  height={Math.max(160, Object.keys(c.owners).length * 36)}
                  hideFilter
                  xScaleType="categorical"
                  empty={<Box>No owners recorded</Box>}
                />
              </Container>
            )}</Await>
          </Grid>

          {history.data && history.data.length > 1 && (
            <Container header={<Header variant="h2" description="One point per snapshot">History</Header>}>
              <LineChart
                series={[{ title: "Exposure", type: "line", data: history.data.map((h) => ({ x: new Date(h.takenAt), y: h.exposure })) }]}
                xScaleType="time"
                height={200}
                hideFilter
                hideLegend
                empty={<Box>No history</Box>}
              />
            </Container>
          )}
        </SpaceBetween>
      )}</Await>
    </ContentLayout>
  );
}
