import { useMemo } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Background,
  Controls,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { apiClient } from "@/lib/api/client";
import type { Asset, Incident, Paged, Relationship, SimulatorRun } from "@/types/api";
import { Panel, SeverityBadge, SimulatedBadge } from "@/components/shared/badges";
import { EmptyState, ErrorNote, LoadingBlock } from "@/components/shared/ui";
import { severityColor } from "@/components/shared/charts";

interface AssetNodeData extends Record<string, unknown> {
  label: string;
  criticality: string;
  status: string;
  isSimulated: boolean;
  inAttackPath: boolean;
  hasIncident: boolean;
}

type AssetFlowNode = Node<AssetNodeData, "asset">;

function AssetNode({ data }: NodeProps<AssetFlowNode>) {
  const color = severityColor(data.criticality);
  return (
    <div
      className="min-w-[140px] rounded-md border bg-surface-raised px-2.5 py-2 shadow-lg"
      style={{ borderColor: data.inAttackPath ? "#FF3B4E" : `${color}66`, boxShadow: data.inAttackPath ? "0 0 14px rgba(255,59,78,0.35)" : undefined }}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="font-mono text-[11px] font-semibold text-slate-100">{data.label}</span>
        <span className="size-2 rounded-full" style={{ backgroundColor: color }} />
      </div>
      <p className="mt-1 font-mono text-[9px] uppercase tracking-wider text-slate-500">
        {data.criticality} · {data.status}
      </p>
      <div className="mt-1 flex flex-wrap gap-1">
        {data.hasIncident && (
          <span className="rounded border border-severity-high/50 bg-severity-high/10 px-1 font-mono text-[8px] text-severity-high">INCIDENT</span>
        )}
        {data.inAttackPath && (
          <span className="rounded border border-severity-critical/50 bg-severity-critical/10 px-1 font-mono text-[8px] text-severity-critical">ATTACK PATH</span>
        )}
        {data.isSimulated && (
          <span className="rounded border border-severity-medium/50 bg-severity-medium/10 px-1 font-mono text-[8px] text-severity-medium">SIMULATED</span>
        )}
      </div>
    </div>
  );
}

const nodeTypes = { asset: AssetNode };

export function ThreatMapPage() {
  const assetsQuery = useQuery({
    queryKey: ["threat-map", "assets"],
    queryFn: async () => (await apiClient.get<Paged<Asset>>("/assets", { params: { page_size: 200 } })).data,
  });
  const relationshipsQuery = useQuery({
    queryKey: ["threat-map", "relationships"],
    queryFn: async () => (await apiClient.get<Relationship[]>("/assets/relationships")).data,
  });
  const incidentsQuery = useQuery({
    queryKey: ["incidents", "for-map"],
    queryFn: async () => (await apiClient.get<Paged<Incident>>("/incidents", { params: { page_size: 200 } })).data,
  });
  const runsQuery = useQuery({
    queryKey: ["simulator-runs"],
    queryFn: async () => (await apiClient.get<SimulatorRun[]>("/simulator/runs")).data,
  });

  const assets = assetsQuery.data?.items ?? [];
  const relationships = relationshipsQuery.data ?? [];
  const latestRun = useMemo(() => {
    const runs = runsQuery.data ?? [];
    return runs.find((run) => Array.isArray(run.attack_path) && run.attack_path.length > 0) ?? null;
  }, [runsQuery.data]);

  const incidentAssetIds = useMemo(() => {
    const ids = new Set<string>();
    // Incident list does not embed assets; linked assets are marked when opened from the API detail endpoint.
    return ids;
  }, [incidentsQuery.data]);

  const { nodes, edges } = useMemo(() => {
    const active = assets.filter((a) => a.status !== "retired");
    const width = 900;
    const height = 560;
    const radius = Math.min(width, height) / 2 - 90;
    const centerX = width / 2;
    const centerY = height / 2;
    const map = new Map(active.map((asset) => [asset.id, asset]));
    const attackPath = latestRun?.attack_path ?? [];

    const mappedNodes: AssetFlowNode[] = active.map((asset, index) => {
      const angle = (2 * Math.PI * index) / Math.max(active.length, 1) - Math.PI / 2;
      const groupedPosition = active.length <= 1 ? { x: centerX - 70, y: centerY - 30 } : {
        x: centerX + radius * Math.cos(angle) - 70,
        y: centerY + radius * Math.sin(angle) - 26,
      };
      return {
        id: asset.id,
        type: "asset",
        position: groupedPosition,
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: asset.hostname,
          criticality: asset.criticality,
          status: asset.status,
          isSimulated: asset.is_simulated || attackPath.includes(asset.id),
          inAttackPath: attackPath.includes(asset.id),
          hasIncident: incidentAssetIds.has(asset.id),
        },
      };
    });

    const mappedEdges: Edge[] = relationships
      .filter((rel) => rel.source_asset_id && rel.target_asset_id && map.has(rel.source_asset_id) && map.has(rel.target_asset_id))
      .map((rel) => ({
        id: rel.id,
        source: rel.source_asset_id as string,
        target: rel.target_asset_id as string,
        label: `${rel.relation_type}${rel.port ? `:${rel.port}` : ""}`,
        animated: attackPath.includes(rel.source_asset_id as string) && attackPath.includes(rel.target_asset_id as string),
        style: { stroke: "#3b4450", strokeWidth: 1.5 },
        labelStyle: { fill: "#94a3b8", fontSize: 9, fontFamily: "JetBrains Mono, monospace" },
        labelBgStyle: { fill: "#121417" },
        markerEnd: { type: MarkerType.ArrowClosed, color: "#3b4450" },
      }));

    return { nodes: mappedNodes, edges: mappedEdges };
  }, [assets, relationships, latestRun, incidentAssetIds]);

  return (
    <div className="space-y-5">
      <header>
        <p className="font-mono text-[10px] uppercase tracking-[0.24em] text-accent">Threat visualization</p>
        <h1 className="mt-1 text-2xl font-semibold tracking-tight text-slate-100">Threat Map</h1>
        <p className="mt-1 max-w-3xl text-xs text-slate-500">
          This map shows only relationships recorded in your inventory. It never discovers or claims unmeasured connections.
          Attack path highlights come from the latest simulator run and are labeled SIMULATED.
        </p>
      </header>

      {(assetsQuery.isError || relationshipsQuery.isError) && <ErrorNote message="Could not load map data." />}
      {assetsQuery.isPending && <LoadingBlock />}

      <div className="grid gap-4 lg:grid-cols-4">
        <div className="lg:col-span-3">
          <div className="h-[560px] overflow-hidden rounded-lg border border-border bg-surface-raised">
            {assets.length === 0 ? (
              <div className="flex h-full items-center justify-center p-6">
                <EmptyState title="No recorded assets" body="Add assets and record relationships to see them on the map." />
              </div>
            ) : (
              <ReactFlow
                nodes={nodes}
                edges={edges}
                nodeTypes={nodeTypes}
                fitView
                proOptions={{ hideAttribution: true }}
                nodesDraggable
                nodesConnectable={false}
                elementsSelectable
                style={{ background: "#0A0B0D" }}
              >
                <Background color="#23272D" gap={24} />
                <Controls className="!border-border !bg-surface-raised" />
                <MiniMap pannable zoomable nodeColor={(node) => severityColor(String((node.data as AssetNodeData).criticality ?? "unknown"))} maskColor="rgba(10,11,13,0.75)" />
              </ReactFlow>
            )}
          </div>
        </div>

        <div className="space-y-4">
          <Panel title="Legend">
            <ul className="space-y-2 text-xs text-slate-400">
              <li className="flex items-center gap-2"><span className="size-2.5 rounded-sm bg-severity-critical" /> Critical asset</li>
              <li className="flex items-center gap-2"><span className="size-2.5 rounded-sm bg-severity-high" /> High asset</li>
              <li className="flex items-center gap-2"><span className="size-2.5 rounded-sm bg-severity-medium" /> Medium asset</li>
              <li className="flex items-center gap-2"><span className="size-2.5 rounded-sm bg-severity-low" /> Low asset</li>
              <li className="flex items-center gap-2"><span className="h-0.5 w-4 bg-slate-500" /> Recorded relationship (edge)</li>
              <li className="flex items-center gap-2"><span className="h-0.5 w-4 bg-severity-critical" /> Simulated attack path edge</li>
            </ul>
          </Panel>

          <Panel title="Recorded snapshot">
            <dl className="space-y-1.5 font-mono text-[11px] text-slate-400">
              <div className="flex justify-between"><dt className="text-slate-500">Assets on map</dt><dd>{assets.filter((a) => a.status !== "retired").length}</dd></div>
              <div className="flex justify-between"><dt className="text-slate-500">Recorded links</dt><dd>{relationships.length}</dd></div>
              <div className="flex justify-between"><dt className="text-slate-500">Active incidents</dt><dd>{(incidentsQuery.data?.items ?? []).filter((i) => i.status !== "resolved").length}</dd></div>
            </dl>
          </Panel>

          {latestRun ? (
            <Panel title="Latest simulated attack path">
              <div className="mb-2"><SimulatedBadge /></div>
              <p className="font-mono text-[11px] text-slate-400">
                Scenario: <span className="text-slate-200">{latestRun.scenario}</span>
              </p>
              <ol className="mt-2 space-y-1 font-mono text-[11px] text-slate-300">
                {latestRun.attack_path.map((id, idx) => {
                  const asset = assets.find((a) => a.id === id);
                  return (
                    <li key={`${id}-${idx}`} className="flex items-center gap-2">
                      <span className="text-slate-600">{idx + 1}.</span>
                      <Link to={`/assets/${id}`} className="hover:text-accent">{asset?.hostname ?? id}</Link>
                    </li>
                  );
                })}
              </ol>
              <p className="mt-3 text-[11px] text-slate-500">Simulated events target recorded assets only. They are not real attacks.</p>
            </Panel>
          ) : (
            <Panel title="Simulated attack path">
              <p className="text-[11px] text-slate-500">No simulator run with an attack path yet. Start one in the Simulator to preview a labeled path.</p>
            </Panel>
          )}

          <Panel title="Relationship list">
            {relationships.length === 0 ? (
              <p className="font-mono text-[11px] text-slate-600">No recorded relationships. Add them from an asset page.</p>
            ) : (
              <ul className="max-h-48 space-y-1 overflow-y-auto font-mono text-[10px] text-slate-400">
                {relationships.map((rel) => (
                  <li key={rel.id}>
                    {rel.source_hostname} → {rel.target_hostname} <span className="text-slate-600">({rel.relation_type}{rel.port ? `:${rel.port}` : ""})</span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>
      </div>
      <p className="font-mono text-[10px] text-slate-600">
        <SeverityBadge severity="info" className="mr-2" />
        Map nodes can be dragged to arrange the view. Positions are not stored.
      </p>
    </div>
  );
}
