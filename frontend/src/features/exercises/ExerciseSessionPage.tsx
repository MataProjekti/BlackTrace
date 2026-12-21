import { Link, useParams, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft } from "lucide-react";
import { apiClient } from "@/lib/api/client";
import type { ScenarioContent } from "@/types/api";
import { EmptyState, ErrorNote, LoadingBlock } from "@/components/shared/ui";
import { ScenarioPlayer } from "@/features/lab/ScenarioPlayer";

export function ExerciseSessionPage() {
  const { exerciseId } = useParams<{ exerciseId: string }>();
  const [params] = useSearchParams();
  const difficulty = params.get("difficulty") ?? "beginner";

  const contentQuery = useQuery({
    queryKey: ["exercise-content", exerciseId, difficulty],
    queryFn: async () => (await apiClient.get<ScenarioContent>(`/lab/exercises/${exerciseId}`, { params: { difficulty } })).data,
    enabled: Boolean(exerciseId),
    retry: false,
  });

  if (contentQuery.isPending) return <LoadingBlock label="Loading exercise..." />;
  if (contentQuery.isError || !contentQuery.data) {
    return (
      <div className="space-y-3">
        <Link to="/exercises" className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-wider text-slate-500 hover:text-accent"><ArrowLeft className="size-3" /> Exercises</Link>
        <ErrorNote message="This exercise could not be loaded." />
        <EmptyState title="Exercise unavailable" body="Pick another exercise from the hub." />
      </div>
    );
  }

  return <ScenarioPlayer content={contentQuery.data} module="exercise" backTo="/exercises" backLabel="Exercises" />;
}
